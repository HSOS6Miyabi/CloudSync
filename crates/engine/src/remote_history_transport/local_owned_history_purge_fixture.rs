use super::*;
#[test]
fn actual_owned_archive_purge_preserves_current_and_requires_confirmation()->Result<()>{
 use crate::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,HistoryEditWire,HistoryPurgeOwnerPreview,HistoryPurgeOwnerReceipt};
 use crate::remote_history_journal::flow::{archive_then_replace,ReplacementSourcePlan,VerifiedReplacement,observe_history_inventory,apply_history_purge_from_observed};
 use cloudsync_base::remote_history::{CurrentFileVersion,history_status,HistoryFamily,ProviderHistory,archive_path};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use std::io::Write;
 let d=tempfile::tempdir()?;let root=d.path().join("remote");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
 fs::create_dir(root.join(".cloudsync-direct"))?;
 let scope=[51;32];let owner=[52;32];let store=Store::Local(root.clone());let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
 let parent_id=cloudsync_base::model::ordinary_directory_full_identity(&root.join(".cloudsync-direct"))?;
 let mut conn=cloudsync_workspace_state::open(&state)?;
 let measured=super::probe::measure_explicit_owned_scope(&mut conn,&store,scope,owner,&root_id,".cloudsync-direct",&parent_id,
    super::probe::ProbePurpose::HistoryMoveAndArchive,[53;32],[54;32],[55;32])?;
 let(move_cap,permanent)=measured.history()?;
 let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let actual=observe_fresh_root(&store)?.context("actual history root absent")?;assert_eq!(actual,root_id);
 let nonce="0123456789abcdef0123456789abcdef";
 journal.reserve_root(&actual,nonce)?;let ticket=journal.arm_root_create(&actual,nonce)?;
 let root_proof=create_fresh_root(&store,&ticket)?;journal.verify_created_root(ticket,&root_proof)?;
 let transport=LocalHistoryTransport::open(&store,&journal,&root_proof,scope,owner)?;
 let relative="current.bin";let old_bytes=b"previous owned synthetic version";fs::write(root.join(relative),old_bytes)?;
 let(old,logical)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,relative,old_bytes,&root_id)?;
 let current=CurrentFileVersion{logical_id:logical.logical_id,relative:relative.into(),object_id:old.object_id,object_version:old.object_version,stored_bytes:old.stored_bytes};
 let when=5060;let archive=archive_path(relative,when)?;let tail=archive.strip_prefix(".cloudsync-history/").context("archive root")?;
 let mut prefix=String::new();
 if let Some((parent,_))=tail.rsplit_once('/'){
  for part in parent.split('/'){
   if !prefix.is_empty(){prefix.push('/')}prefix.push_str(part);
   if let Some(id)=transport.observe_fresh_directory(&journal,&prefix)?{
    journal.reserve_directory(&root_proof,&prefix,&id)?;let ticket=journal.arm_directory_create(&root_proof,&prefix,&id)?;
    let created=transport.create_owned_directory(&journal,&ticket)?;journal.verify_created_directory(&root_proof,ticket,&created)?;
   }
  }
 }
 let new_bytes=b"new current synthetic bytes";
 let source=ReplacementSourcePlan{logical_id:logical.logical_id,relative:relative.into(),native_source_identity:"synthetic-static-source".into(),logical_bytes:new_bytes.len() as u64,logical_blake3:*blake3::hash(new_bytes).as_bytes(),source_proof:[56;32]};
 let status=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,Some(move_cap),true,Some(10),false);
 assert!(status.enabled);
 let op="4567890abcdef1234567890abcdef123";
 let outcome=archive_then_replace(&mut journal,&transport,move_cap,&status,op,&current,when,&source,|_|Ok(()),|_|{
  let mut f=fs::OpenOptions::new().write(true).create_new(true).open(root.join(relative))?;f.write_all(new_bytes)?;f.sync_all()?;drop(f);
  let held=open_observe(&root.join(relative))?;let object=receipt(&held,relative)?;
  let exact=observation_digest(("fixture-native-current-publication",&object,source.logical_blake3))?;
  Ok(VerifiedReplacement{logical_id:logical.logical_id,logical_bytes:source.logical_bytes,logical_blake3:source.logical_blake3,object,stored_relative:relative.into(),exact_publication_proof:exact})
 })?;
 let projection=journal.confirmed_history_projection(relative)?.context("fixture projection")?;
 // Synthetic index receipt is explicit here; physical archive/current are real.
 journal.settle_history_projected(&projection,[57;32])?;
 assert!(root.join(&outcome.archived.archive_relative).exists());assert_eq!(fs::read(root.join(relative))?,new_bytes);
 fs::write(root.join("foreign.bin"),b"unrelated fixture")?;
 let inventory=observe_history_inventory(&journal,&transport)?;
 // Actual live-WAL qualified readonly SDK snapshot on this owned fixture.
 // No writer lock, state creation, recovery, or provider mutation.
 let state_names=||->Result<std::collections::BTreeSet<std::ffi::OsString>>{
  Ok(fs::read_dir(&state)?.map(|entry|entry.map(|e|e.file_name())).collect::<std::io::Result<_>>()?)
 };
 let before=state_names()?;
 assert!(absent(&root.join(".cloudsync-direct/write.lock"))?);
 let(_,readonly)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
  let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
  let adapter=LocalHistoryTransport::open_readonly(&store,&view,&root_proof,scope,owner)?;
  crate::remote_history_journal::flow::observe_history_inventory_readonly(&view,&adapter)
 })?;
 assert_eq!(readonly.purge_preview()?,inventory.purge_preview()?);assert_eq!(state_names()?,before);
 // Capture under the real authenticated readonly state transaction, then
 // drop the transaction before the separate Send native scan runs.
 use cloudsync_base::snapshot_policy::BrowseSnapshotLimits;
 let capture=||->Result<DetachedLocalHistoryRead>{
  let(_,plan)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
   let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
   LocalHistoryTransport::open_readonly(&store,&view,&root_proof,scope,owner)?
    .prepare_detached_history_read(&view,BrowseSnapshotLimits::default(),||false)
  })?;
  Ok(plan)
 };
 let runtime=cloudsync_transfer_io::runtime()?;
 fn check_send<T:Send>(_:&T){}
 let task=capture()?.sweep(||false);check_send(&task);
 let complete=cloudsync_transfer_io::wait_on(runtime,task)?;
 let(_,detached)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
  let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
  complete.finish(&view,||false)
 })?;
 assert_eq!(detached.purge_preview()?,inventory.purge_preview()?);
 assert_eq!(state_names()?,before);
 let visits=std::sync::atomic::AtomicUsize::new(0);
 let cancellation=cloudsync_transfer_io::wait_on(runtime,capture()?.sweep(||visits.fetch_add(1,std::sync::atomic::Ordering::Relaxed)>=4));
 assert!(cancellation.is_err()&&visits.load(std::sync::atomic::Ordering::Relaxed)>=5);
 // Detached native authority cannot adopt a foreign archive leaf that
 // appeared after the capture, even though the SQLite rows did not change.
 let plan=capture()?;let foreign_archive=root.join(HISTORY_ROOT).join("unrecorded-fixture.bin");
 fs::write(&foreign_archive,b"not owned")?;
 let mismatch=cloudsync_transfer_io::wait_on(runtime,plan.sweep(||false));fs::remove_file(&foreign_archive)?;
 assert!(mismatch.is_err());assert_eq!(state_names()?,before);
 let stale=cloudsync_transfer_io::wait_on(runtime,capture()?.sweep(||false))?;
 assert!(absent(&root.join(".cloudsync-direct/write.lock"))?);
 assert_eq!(fs::read(root.join(relative))?,new_bytes);

 let mut cmd=PolicyEditCommand{expected_control_generation:1,expected_revision:1,expected_split_revision:0,target:None,edit:PolicyEditWire::History{request:HistoryEditWire::PreviewPurge}};
 let envelope=HistoryPurgeOwnerPreview::from_actual_owner(&cmd,scope,owner,&status,&inventory)?;
 assert_eq!(envelope.deletion_preview.count,1);
 cmd.edit=PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:envelope.preview_token.clone(),confirm_irreversible:false}};
 assert!(HistoryPurgeOwnerPreview::from_actual_owner(&cmd,scope,owner,&status,&inventory).is_err());
 cmd.edit=PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:"a".repeat(64),confirm_irreversible:true}};
 assert!(HistoryPurgeOwnerPreview::from_actual_owner(&cmd,scope,owner,&status,&inventory).is_err());
 assert!(root.join(&outcome.archived.archive_relative).exists());
 cmd.edit=PolicyEditWire::History{request:HistoryEditWire::Purge{preview_token:envelope.preview_token.clone(),confirm_irreversible:true}};
 let confirmed=HistoryPurgeOwnerPreview::from_actual_owner(&cmd,scope,owner,&status,&inventory)?;
 let receipts=apply_history_purge_from_observed(&mut journal,&transport,permanent,&inventory,&confirmed.deletion_preview,true,&["abcdef0123456789abcdef0123456789".into()])?;
 let terminal=HistoryPurgeOwnerReceipt::from_settled(&cmd,scope,owner,&confirmed,receipts)?;
 assert_eq!(terminal.versions,1);assert!(absent(&root.join(&outcome.archived.archive_relative))?);
 assert_eq!(fs::read(root.join(relative))?,new_bytes);assert_eq!(fs::read(root.join("foreign.bin"))?,b"unrelated fixture");
 assert_eq!(observe_history_inventory(&journal,&transport)?.purge_preview()?.count,0);
 let stale_result=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
  let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
  stale.finish(&view,||false)
 });
 assert!(stale_result.is_err(),"the pre-purge detached proof must not survive a changed actual journal");
 // After actual owned mutation is complete, close the writer and verify
 // checkpointed immutable readonly inspection stays noncreating too.
 drop(journal);let before=state_names()?;
 let(_,empty)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
  let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
  let adapter=LocalHistoryTransport::open_readonly(&store,&view,&root_proof,scope,owner)?;
  crate::remote_history_journal::flow::observe_history_inventory_readonly(&view,&adapter)
 })?;
 assert_eq!(empty.purge_preview()?.count,0);assert_eq!(state_names()?,before);
 assert!(absent(&root.join(".cloudsync-direct/write.lock"))?);Ok(())
}
