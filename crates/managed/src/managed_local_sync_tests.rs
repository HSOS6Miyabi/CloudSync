use super::{run_registered,Action,Compression,MASTER_ENV,ManagedSession,ManagedFamilyPreflight,ManagedFamilyLease};
use cloudsync_base::managed_local_security;
use std::{fs,path::{Path,PathBuf},process::Command};
const MASTER:&str="synthetic auto managed sync master";
fn root()->PathBuf{fixture_root(false)}
// A materialized download is a hard link from the managed private stage.
// Its inherited ACL stays with the file. A replacement and the independent
// race candidate must inherit that same ACL even under a user-only TEMP.
fn fixture_root(match_stage_acl:bool)->PathBuf{
 let mut b=[0u8;8];getrandom::fill(&mut b).unwrap();
 let r=std::env::temp_dir().join(format!("dot-cs-managed-sync-{}-{:x}",std::process::id(),u64::from_le_bytes(b)));
 if match_stage_acl{managed_local_security::create_private(&r).unwrap()}else{fs::create_dir(&r).unwrap()}
 fs::create_dir(r.join("workspace-a")).unwrap();fs::create_dir(r.join("workspace-b")).unwrap();r
}
fn bytes(label:&str,n:usize)->Vec<u8>{format!("synthetic sync actual {label}\r\n").as_bytes().iter().cycle().copied().take(n).collect()}
fn write_owned(p:impl AsRef<Path>,b:impl AsRef<[u8]>)->anyhow::Result<()>{managed_local_security::fixture_write_owned_file(p.as_ref(),b.as_ref())}
fn fixture_plan(state:&Path,fresh:bool,new_repo:bool)->anyhow::Result<ManagedFamilyPreflight>{
 let root=state.parent().unwrap();
 let (id,workspace)=match state.file_name().and_then(|n|n.to_str()){
  Some("state-a")=>("fixture-a",root.join("workspace-a")),
  Some("state-b")=>("fixture-b",root.join("workspace-b")),
  _=>anyhow::bail!("fixture state scope"),
 };
 let repo=root.join("repo");
 let cfg:cloudsync_store::remote_store::Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":repo},"credentials":{}}))?;
 let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight(id,&workspace,state,"managed-local",false,cloudsync_base::processor_family::ProcessorFamily::CloudSync,&cfg,fresh)?;
 ManagedFamilyPreflight::new(route,cfg,&workspace,state,fresh.then_some(repo.as_path()),"managed-local",fresh,new_repo,fresh)
}
fn run(state:&Path,action:Action)->anyhow::Result<serde_json::Value>{
 let fresh=matches!(&action,Action::Init{..}|Action::Attach{..});
 let new_repo=matches!(&action,Action::Init{..});
 run_registered(fixture_plan(state,fresh,new_repo)?,action)
}
fn fixture_lease(state:&Path)->anyhow::Result<ManagedFamilyLease>{fixture_plan(state,false,false)?.open_existing()}
fn fixture_open(state:&Path)->anyhow::Result<ManagedSession>{ManagedSession::open_registered(fixture_lease(state)?)}
#[test]fn sync_worker(){
 let Some(p)=std::env::var_os("CS_OWN_SYNC_ROOT")else{return};let r=PathBuf::from(p).canonicalize().unwrap();assert_eq!(r.parent(),Some(std::env::temp_dir().canonicalize().unwrap().as_path()));assert!(r.file_name().and_then(|x|x.to_str()).is_some_and(|x|x.starts_with("dot-cs-managed-sync-")));
 let mode=std::env::var("CS_OWN_SYNC_MODE").unwrap();let a=r.join("state-a");let b=r.join("state-b");
 let val=match mode.as_str(){
 "init-a"=>run(&a,Action::Init{workspace:r.join("workspace-a"),repository:r.join("repo"),compression:Compression::Zstd,content_crypt:true}).unwrap(),
 "attach-b"=>run(&b,Action::Attach{workspace:r.join("workspace-b"),repository:r.join("repo")}).unwrap(),
 "sync-a"=>run(&a,Action::SyncOnce).unwrap(),
 "single-read-cleanup-unknown-b"=>fixture_open(&b).unwrap().fixture_failed_unpublished_cleanup_changed_original("cold.bin").unwrap(),
 "single-read-full-sync-fault-b"|"single-read-full-cas-drift-b"=>{
  use crate::local_managed_repository::{fixture_reset_preview_access_counts,fixture_preview_access_counts,reset_preview_access_telemetry,preview_access_telemetry};
  let session=fixture_open(&b).unwrap();fixture_reset_preview_access_counts();reset_preview_access_telemetry();
  let(value,stage_counts)=super::managed_sync::with_sync_counts(||session.fixture_sync_full_candidate_fault("cold.bin",mode=="single-read-full-cas-drift-b")).unwrap();
  let counts=fixture_preview_access_counts();let telemetry=preview_access_telemetry();
  serde_json::json!({"report":value["report"],"fault":value["fault"],"original_attempts":counts.0,"successful_wire_bytes":telemetry.original_bytes_read,"stage_counts":stage_counts})
 },
 "selected-explicit-missing-anchor-a"=>fixture_open(&a).unwrap().fixture_selected_explicit_missing_anchor_hold().unwrap(),
 "selected-ack-rollback-a"=>fixture_open(&a).unwrap().fixture_selected_ack_rollback().unwrap(),
 "active-user-confirm-roundtrip-a"=>fixture_open(&a).unwrap().fixture_active_user_confirmation_roundtrip().unwrap(),
 "selected-explicit-upload-a"=>fixture_open(&a).unwrap().fixture_selected_explicit_route("Included/local.txt").unwrap(),
 "selected-batch-a"=>fixture_open(&a).unwrap().fixture_selected_batch().unwrap(),
 "selected-explicit-download-a"=>fixture_open(&a).unwrap().fixture_selected_explicit_route("Included/remote.txt").unwrap(),
 "selected-fresh-download-a"=>fixture_open(&a).unwrap().fixture_selected_fresh_remote_download().unwrap(),
 "selected-fresh-upload-a"=>fixture_open(&a).unwrap().fixture_selected_fresh_local_upload().unwrap(),
 "selected-fresh-upload-read-b"=>run(&b,Action::Get{path:"Included/local.txt".into()}).unwrap(),
 "selected-pass-witness-a"=>fixture_open(&a).unwrap().fixture_selected_pass_witness_short_borrows().unwrap(),
 "active-scope-store-a"=>fixture_open(&a).unwrap().fixture_active_selection_store_review_and_reopen().unwrap(),
 "active-scope-preflight-hold-a"=>fixture_open(&a).unwrap().fixture_active_selection_preflight_hold().unwrap(),
 "catalog-stale-put-a"=>{
  let w:serde_json::Value=serde_json::from_slice(&fs::read(r.join("catalog-actions-fixture.json")).unwrap()).unwrap();
  run(&a,Action::Put{path:"course/file.txt".into(),expected:w["generation"].as_u64().unwrap()}).unwrap()
 },
 "catalog-final-actions-b"=>{
  let w:serde_json::Value=serde_json::from_slice(&fs::read(r.join("catalog-actions-fixture.json")).unwrap()).unwrap();let session=fixture_open(&b).unwrap();
  let generation=w["generation"].as_u64().unwrap();let logical=w["logical"].as_str().unwrap().to_owned();let proposal=w["proposal"].as_str().unwrap().to_owned();
  let get=session.execute(Action::Get{path:"course/file.txt".into()}).unwrap();
  let history=session.execute(Action::History{generation,id:logical.clone(),output:"history.bin".into()}).unwrap();
  let first=managed_local_security::identity(&r.join("workspace-b/history.bin"),false).unwrap();
  let history_again=session.execute(Action::History{generation,id:logical.clone(),output:"history.bin".into()}).unwrap();assert_eq!(history,history_again);assert_eq!(managed_local_security::identity(&r.join("workspace-b/history.bin"),false).unwrap(),first);
  let proposal_result=session.execute(Action::Proposal{id:proposal.clone(),output:"proposal.bin".into()}).unwrap();
  let conflict=session.execute(Action::History{generation,id:logical,output:"occupied.bin".into()}).is_err();
  let proposal_conflict=session.execute(Action::Proposal{id:proposal,output:"occupied.bin".into()}).is_err();
  serde_json::json!({"get":get,"history":history,"proposal":proposal_result,"conflicts_preserved":conflict&&proposal_conflict})
 },
 "workspace-selection-union-b"=>{
  let s=fixture_open(&b).unwrap();
  let first=s.workspace_selection_tree_json("",None,0,2).unwrap();
  let context:super::ManagedWorkspaceContext=serde_json::from_value(first["context"].clone()).unwrap();
  let second=s.workspace_selection_tree_json("",Some(&context),2,2).unwrap();
  let shared=s.workspace_selection_tree_json("shared",Some(&context),0,10).unwrap();
  let local=s.workspace_selection_tree_json("local",Some(&context),0,10).unwrap();
  let preview=s.preview_workspace_selection(super::ManagedWorkspaceSelectionDraft{context:context.clone(),
   selection:cloudsync_base::allow_roots::Selection::Only(vec!["Local".into(),"Shared".into()])}).unwrap();
  let mut stale=context;stale.local_inventory="0".repeat(64);
  let drift=s.preview_workspace_selection(super::ManagedWorkspaceSelectionDraft{context:stale,
   selection:cloudsync_base::allow_roots::Selection::All}).err().is_some_and(|e|e.to_string()=="managed workspace draft context changed; review again");
  serde_json::json!({"first":first,"second":second,"shared":shared,"local":local,"preview":preview,"drift":drift})
 },
 "native-deployment-status-a"=>fixture_open(&a).unwrap().native_preview_deployment_status().unwrap(),
 "gated-preview-session-revocation-a"=>{
  use super::resident_owner::{ItemRequest,ItemApproval,ResidentPreviewHost,RevocationGate};
  struct NoApproval;
  impl ResidentPreviewHost for NoApproval{
   fn current_approval(&self,_:&ItemRequest)->Option<ItemApproval>{panic!("status-only fixture reached a renderer")}
  }
  let gate=RevocationGate::new();
  let session=ManagedSession::open_registered_with_preview_host_and_gate(fixture_lease(&a).unwrap(),Box::new(NoApproval),gate.clone()).unwrap();
  let before=session.execute(Action::List).unwrap();
  assert_eq!(session.packed_preview_capabilities().unwrap()["native_worker_status"],"item_authorization_required");
  assert_eq!(session.native_preview_deployment_status().unwrap()["image_previews_available"],true);
  assert_eq!(session.inspect_preview_pack_summary().unwrap()["pack_generation"],0);
  gate.revoke();
  let denied=[session.native_preview_deployment_status(),session.packed_preview_capabilities(),session.inspect_preview_pack_summary(),
   session.read_packed_preview_json("never-read.png")].into_iter().all(|r|r.err().is_some_and(|e|e.to_string()=="managed preview session authority revoked"));
  // The profile master is consumed by the first open. Check this session's
  // ordinary List independently, and use a separate worker for a fresh open.
  let ordinary_list=session.execute(Action::List).unwrap()==before;drop(session);
  let already_revoked_denied=ManagedSession::open_registered_with_preview_host_and_gate(fixture_lease(&a).unwrap(),Box::new(NoApproval),gate)
   .err().is_some_and(|e|e.to_string()=="managed preview session gate already revoked");
  serde_json::json!({"all_preview_routes_denied":denied,"ordinary_list_unchanged":ordinary_list,
   "already_revoked_denied":already_revoked_denied})
 },
 "fresh-ungated-preview-session-a"=>{
  let ordinary=fixture_open(&a).unwrap();
  serde_json::json!({"capabilities":ordinary.packed_preview_capabilities().unwrap(),"list":ordinary.execute(Action::List).unwrap()})
 },
 #[cfg(feature="resident-preview-worker")]
 "native-activation-mismatched-repository-a"=>{
  use super::resident_owner::{SharedNativePublicationGrant,RevocationGate,WorkerResourceBudgets};
  let s=fixture_open(&a).unwrap();
  let grant=SharedNativePublicationGrant{repository:"0".repeat(64),shared_scope:"1".repeat(64),
   generation:1,shared_policy_digest:"2".repeat(64),package_digest:"3".repeat(64)};
  let install_parent=r.join("must-not-be-created");
  let err=s.activate_signed_native_preview(&grant,RevocationGate::new(),&install_parent,
    "must-not-be-created",1,WorkerResourceBudgets::default()).err().unwrap();
  serde_json::json!({"denied":err.to_string()=="native preview owner grant belongs to a different repository","installation_absent":!install_parent.exists()})
 },
 "scoped-previews-a"=>{
   let s=fixture_open(&a).unwrap();
   s.fixture_sync_scoped_with_previews(cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])).unwrap()
 },
 "scoped-preview-cold-b"=>{
   let s=fixture_open(&b).unwrap();
   crate::local_managed_repository::fixture_reset_preview_access_counts();
   let summary=s.inspect_preview_pack_summary().unwrap();
   let admitted=s.read_packed_preview_json("Included/photo.png").unwrap();
   let excluded=s.read_packed_preview_json("Excluded/photo.png").err().is_some_and(|e|e.to_string()=="no published preview stamp");
   let (original,ranges)=crate::local_managed_repository::fixture_preview_access_counts();
   serde_json::json!({"summary":summary,"admitted":admitted,"excluded":excluded,"original":original,"ranges":ranges})
 },

 "sync-previews-a"=>run(&a,Action::SyncOnceWithPreviews).unwrap(),
 #[cfg(feature="resident-preview-worker")]
 "deny-native-previews-a"=>{
  use super::resident_owner::{ItemRequest,ItemApproval,ResidentPreviewHost};
  use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
  struct Deny(Arc<AtomicUsize>);
  impl ResidentPreviewHost for Deny{
   fn current_approval(&self,r:&ItemRequest)->Option<ItemApproval>{
    assert!(r.publish && r.catalog_generation>0 && r.session.len()==64 && r.epoch.len()==64);
    assert_eq!(r.policy_digest.len(),64);
    self.0.fetch_add(1,Ordering::SeqCst);
    match r.path.as_str(){
     "Projects/Docs/file.pdf"=>None,
     "Projects/Docs/file.mp4"=>{
      let mut wrong=r.clone();wrong.session.clear();
      Some(ItemApproval{request:wrong,shared_scope:"1".repeat(64),generation:1,
        shared_policy_digest:"2".repeat(64),package_digest:"3".repeat(64)})
     }
     _=>panic!("unexpected owner request"),
    }
   }
   fn current_installation(&self,_:&ItemApproval)->Option<crate::preview_pack::NativeWorkerInstallReference>{
    panic!("unauthorized request reached installation")
   }
  }
  let calls=Arc::new(AtomicUsize::new(0));
  let session=ManagedSession::open_registered_with_preview_host(fixture_lease(&a).unwrap(),Box::new(Deny(calls.clone()))).unwrap();
  let result=session.execute(Action::SyncOnceWithPreviews).unwrap();
  assert_eq!(calls.load(Ordering::SeqCst),2);
  result
 },
 "root-shallow-preview-cold-b"=>{
   let s=fixture_open(&b).unwrap();crate::local_managed_repository::fixture_reset_preview_access_counts();
   let summary=s.inspect_preview_pack_summary().unwrap();let top=s.read_packed_preview_json("top.png").unwrap();let leaf=s.read_packed_preview_json("Photos/leaf.png").unwrap();
   let (original,ranges)=crate::local_managed_repository::fixture_preview_access_counts();
   serde_json::json!({"summary":summary,"top":top,"leaf":leaf,"original":original,"ranges":ranges})
 },
 "cold-preview-b"=>{
  let s=fixture_open(&b).unwrap();
  crate::local_managed_repository::fixture_reset_preview_access_counts();
  let got=s.read_packed_preview("Projects/Docs/photo.png");
  let (original,ranges)=crate::local_managed_repository::fixture_preview_access_counts();
  let pixel=got.ok().map(|p|{
   assert_eq!(p.source,cloudsync_formats::desktop_preview::Source::Cloud);
   assert_eq!((p.width,p.height),(256,128));
   image::load_from_memory(&p.bytes).unwrap().to_rgb8().get_pixel(0,0).0
  });
  serde_json::json!({"pixel":pixel,"original":original,"ranges":ranges})
 },
 "cold-preview-wire-b"=>{
  let s=fixture_open(&b).unwrap();
  let caps=s.packed_preview_capabilities().unwrap();
  crate::local_managed_repository::fixture_reset_preview_access_counts();
  let received=s.read_packed_preview_json("Projects/Docs/photo.png").unwrap();
  assert!(s.read_packed_preview_json("Projects/Docs/missing.pdf").is_err());
  let (original,ranges)=crate::local_managed_repository::fixture_preview_access_counts();
  serde_json::json!({"receipt":received,"capabilities":caps,"original":original,"ranges":ranges})
 },
 "profiled-sync-a"=>{let (report,counts)=super::managed_sync::with_sync_counts(||run(&a,Action::SyncOnce)).unwrap();serde_json::json!({"report":report,"counts":counts})},
 "sync-b"=>run(&b,Action::SyncOnce).unwrap(),
 "single-read-normal-b"|"single-read-before-b"|"single-read-write-b"|"single-read-after-b"|"single-read-replace-late-b"|"single-read-preview-b"=>{
  use super::{FixtureMaterializeFault,FIXTURE_MATERIALIZE_FAULT};
  use crate::local_managed_repository::{fixture_reset_preview_access_counts,fixture_preview_access_counts,reset_preview_access_telemetry,preview_access_telemetry};
  let phase=match mode.as_str(){"single-read-before-b"=>Some(FixtureMaterializeFault::BeforeRead),"single-read-write-b"=>Some(FixtureMaterializeFault::DuringWrite),"single-read-after-b"=>Some(FixtureMaterializeFault::AfterVerifiedStage),_=>None};
  if let Some(phase)=phase{FIXTURE_MATERIALIZE_FAULT.with(|slot|{assert!(slot.borrow().is_none());slot.replace(Some(("cold.bin".into(),phase)));});}
  let session=fixture_open(&b).unwrap();fixture_reset_preview_access_counts();reset_preview_access_telemetry();
  let(report,stage_counts)=super::managed_sync::with_sync_counts(||if mode=="single-read-replace-late-b"{session.fixture_sync_history_move_phase("cold.bin","before-old")}else if mode=="single-read-preview-b"{session.execute(Action::SyncOnceWithPreviews)}else{Ok(serde_json::to_value(session.sync_once()?)?)}).unwrap();
  assert!(FIXTURE_MATERIALIZE_FAULT.with(|slot|slot.borrow_mut().take().is_none()),"fixture exact-path fault not consumed");
  let counts=fixture_preview_access_counts();let telemetry=preview_access_telemetry();serde_json::json!({"report":report,"original_attempts":counts.0,"successful_wire_bytes":telemetry.original_bytes_read,"stage_counts":stage_counts})
 },
 "scoped-files-b"=>{
   let s=fixture_open(&b).unwrap();
   serde_json::to_value(s.fixture_sync_once_scoped_files(cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])).unwrap()).unwrap()
 },
 "scoped-dirs-b"|"scope-pending-dir-b"|"scope-moved-dir-b"=>{
   let s=fixture_open(&b).unwrap();
   let selection=cloudsync_base::allow_roots::Selection::Only(vec!["Included".into(),"LocalTransit/Included".into(),"RemoteTransit/Included".into()]);
   let result=s.fixture_sync_once_scoped_directories(selection);
   if mode=="scope-pending-dir-b"{serde_json::json!({"held":result.err().is_some_and(|e|e.to_string()=="managed scope affects unresolved upload")})}
   else if mode=="scope-moved-dir-b"{serde_json::json!({"held":result.err().is_some_and(|e|e.to_string()=="scoped file fixture local path changed")})}
   else{serde_json::to_value(result.unwrap()).unwrap()}
 },
 "put-legacy-implicit-a"=>{
   let s=fixture_open(&a).unwrap();let g=s.execute(Action::List).unwrap()["profile"]["generation"].as_u64().unwrap();
   s.execute(Action::Put{path:"LegacyImplicit/Child/legacy.txt".into(),expected:g}).unwrap()
 },
 "put-legacy-transit-a"=>{
   let s=fixture_open(&a).unwrap();let g=s.execute(Action::List).unwrap()["profile"]["generation"].as_u64().unwrap();
   let omitted=s.execute(Action::Put{path:"LegacyTransit/Omitted/hidden.txt".into(),expected:g}).unwrap();
   assert_eq!(omitted["status"],"committed");
   let g=s.execute(Action::List).unwrap()["profile"]["generation"].as_u64().unwrap();
   let dir=s.execute(Action::MakeDirectory{path:"LegacyTransit/Included".into(),expected:g}).unwrap();
   s.execute(Action::Put{path:"LegacyTransit/Included/admitted.txt".into(),expected:dir["generation"].as_u64().unwrap()}).unwrap()
 },
 "scoped-implicit-hold-b"|"scoped-implicit-transit-b"=>{
   let s=fixture_open(&b).unwrap();let selection=cloudsync_base::allow_roots::Selection::Only(vec![if mode=="scoped-implicit-hold-b"{"LegacyImplicit".into()}else{"LegacyTransit/Included".into()}]);
   let result=s.fixture_sync_once_scoped_directories(selection);
   if mode=="scoped-implicit-hold-b"{serde_json::json!({"held":result.err().is_some_and(|e|e.to_string()=="scoped directory fixture admitted remote directory lacks explicit proof")})}
   else{serde_json::to_value(result.unwrap()).unwrap()}
 },

 "scope-dir-fail-remote-b"|"scope-dir-fail-local-b"=>{
   let s=fixture_open(&b).unwrap();
   let selection=cloudsync_base::allow_roots::Selection::Only(vec!["LocalTransit/Included".into(),"RemoteTransit/Included".into()]);
   let remote=mode=="scope-dir-fail-remote-b";
   let path=if remote{"LocalTransit/Included"}else{"RemoteTransit/Included"};
   serde_json::to_value(s.fixture_sync_once_scoped_directory_failure(selection,path,remote).unwrap()).unwrap()
 },

 "stage-scoped-excluded-b"=>{
   let s=fixture_open(&b).unwrap();s.fixture_stage_new_upload_before_candidate("Excluded/file.txt").unwrap();serde_json::json!({"staged":true})
 },

 "scope-pending-a"=>{
   let s=fixture_open(&a).unwrap();
   let err=s.fixture_sync_once_scoped_files(cloudsync_base::allow_roots::Selection::Only(vec!["Included".into()])).err().unwrap();
   serde_json::json!({"held":err.to_string()=="managed scope affects unresolved upload"})
 },
 "stage-scoped-excluded-a"=>{
   let s=fixture_open(&a).unwrap();
   s.fixture_stage_new_upload_before_candidate("Excluded/file.txt").unwrap();
   serde_json::json!({"staged":true})
 },
 "interrupt-first-upload-a"=>{let s=fixture_open(&a).unwrap();s.fixture_interrupt_upload_after_candidate("first-new.txt").unwrap();serde_json::json!({"interrupted_upload":true})},
 "interrupt-upload-a"=>{let s=fixture_open(&a).unwrap();s.fixture_interrupt_upload_after_candidate("course/file.txt").unwrap();serde_json::json!({"interrupted_upload":true})},
 "stage-before-candidate-a"=>{let s=fixture_open(&a).unwrap();s.fixture_stage_new_upload_before_candidate("course/file.txt").unwrap();serde_json::json!({"staged":true})},
 "hold-unknown-upload-a"=>{let s=fixture_open(&a).unwrap();s.fixture_hold_new_upload_observation("course/file.txt","unknown").unwrap()},
 "hold-excluded-upload-a"=>{let s=fixture_open(&a).unwrap();s.fixture_hold_new_upload_observation("course/file.txt","excluded").unwrap()},
 "hold-identity-upload-a"=>{let s=fixture_open(&a).unwrap();s.fixture_hold_new_upload_observation("course/file.txt","identity").unwrap()},
 "reserved-put"=>{let s=fixture_open(&a).unwrap();let current=s.execute(Action::List).unwrap();serde_json::json!({"rejected":s.execute(Action::Put{path:".cloudsync-managed-state/index.sqlite".into(),expected:current["profile"]["generation"].as_u64().unwrap()}).is_err()})},
 "reserved-owner-a"|"reserved-owner-b"=>{
  // Use the real fixture-local registered lease in the worker's isolated
  // LOCALAPPDATA. A parent test must not inspect the user's registry.
  let (state,folder)=if mode=="reserved-owner-a"{(&a,"workspace-a")}else{(&b,"workspace-b")};
  let lease=fixture_lease(state).unwrap();lease.verify_owner().unwrap();let work=&lease.workspace().work;
  let expected=r.join(folder).canonicalize().unwrap().join(".cloudsync-work");assert_eq!(work,&expected);managed_local_security::ordinary(work,true).unwrap();
  serde_json::json!({"owner_verified":true,"work_id":managed_local_security::identity(work,true).unwrap()})
 },
 "reserved-nested-hold-a"=>{
  let error=run(&a,Action::SyncOnce).expect_err("registered scan must retain unexpected nested work and hold the pass");
  let reason=format!("{error:#}");assert!(reason.contains("unexpected .cloudsync-work directory; retain and inspect"),"must reach the registered work guard: {reason}");
  serde_json::json!({"held":true,"reason":reason})
 },
 "interrupt-legacy-b"=>{let s=fixture_open(&b).unwrap();s.fixture_interrupt_legacy_update("course/file.txt").unwrap();serde_json::json!({"interrupted":true})},
 "unknown-recovery-restore-b"=>{let s=fixture_open(&b).unwrap();s.fixture_sync_recovery_rename_unknown("course/file.txt").unwrap()},
 "unknown-old-moved-b"|"unknown-new-published-b"=>{let s=fixture_open(&b).unwrap();s.fixture_sync_post_rename_unknown("course/file.txt",mode=="unknown-new-published-b").unwrap()},
 "interrupt-b"=>{let s=fixture_open(&b).unwrap();s.fixture_interrupt_managed_update("course/file.txt").unwrap();serde_json::json!({"interrupted":true})},
 "reserved-alias"=>{use std::os::windows::ffi::OsStrExt;let folder=r.join("workspace-a/.cloudsync-managed-state");let w:Vec<u16>=folder.as_os_str().encode_wide().chain(Some(0)).collect();let mut out=vec![0u16;32768];let n=unsafe{windows_sys::Win32::Storage::FileSystem::GetShortPathNameW(w.as_ptr(),out.as_mut_ptr(),out.len() as u32)} as usize;if n==0||n>=out.len(){serde_json::json!({"alias_available":false})}else{let short=String::from_utf16(&out[..n]).unwrap();let alias=Path::new(&short).file_name().unwrap().to_str().unwrap();if alias.eq_ignore_ascii_case(".cloudsync-managed-state"){serde_json::json!({"alias_available":false})}else{let s=fixture_open(&a).unwrap();let current=s.execute(Action::List).unwrap();let g=current["profile"]["generation"].as_u64().unwrap();let rejected=s.execute(Action::Put{path:format!("{alias}/index.sqlite"),expected:g}).is_err();serde_json::json!({"alias_available":true,"rejected":rejected})}}},
 "history-late-writer-b"=>fixture_open(&b).unwrap().fixture_history_late_writer("course/file.txt").unwrap(),
 "history-before-old-b"|"history-after-acl-b"|"history-after-archive-b"=>{let s=fixture_open(&b).unwrap();let phase=match mode.as_str(){"history-before-old-b"=>"before-old","history-after-acl-b"=>"after-acl",_=>"after-archive"};s.fixture_sync_history_move_phase("course/file.txt",phase).unwrap()},
 "interrupt-inherited-a"=>{let s=fixture_open(&a).unwrap();s.fixture_interrupt_inherited_update("ordinary.txt").unwrap();serde_json::json!({"interrupted":true})},
 "recover-a-only"=>{let s=fixture_open(&a).unwrap();s.fixture_recover_pending_only().unwrap();serde_json::json!({"recovered":true})},
 "recover-b-only"=>{let s=fixture_open(&b).unwrap();s.fixture_recover_pending_only().unwrap();serde_json::json!({"recovered":true})},
 "held-ack-race-before-b"|"held-ack-race-after-b"=>{let s=fixture_open(&b).unwrap();s.fixture_recover_held_ack_race(mode=="held-ack-race-before-b").unwrap()},
 "delete-empty"=>{let s=fixture_open(&a).unwrap();let g=s.execute(Action::List).unwrap()["profile"]["generation"].as_u64().unwrap();s.execute(Action::Delete{path:"empty".into(),expected:g}).unwrap()},
 "rename-folder"=>{let s=fixture_open(&a).unwrap();let g=s.execute(Action::List).unwrap()["profile"]["generation"].as_u64().unwrap();s.execute(Action::Rename{from:"folder".into(),to:"moved".into(),expected:g}).unwrap()},
 "list-a"=>run(&a,Action::List).unwrap(),_=>panic!("invalid mode")};
 println!("SYNC_RESULT={val}");
}
fn worker(r:&Path,mode:&str)->serde_json::Value{let o=Command::new(std::env::current_exe().unwrap()).args(["--exact","managed_local_profile::managed_sync_tests::sync_worker","--nocapture"]).env("CS_OWN_SYNC_ROOT",r).env("CS_OWN_SYNC_MODE",mode).env("LOCALAPPDATA",r.join("family-fixture-appdata")).env(MASTER_ENV,MASTER).output().unwrap();assert!(o.status.success(),"{}",String::from_utf8_lossy(&o.stderr));let out=String::from_utf8_lossy(&o.stdout);assert!(!out.contains(MASTER));let line=out.lines().find_map(|l|l.strip_prefix("SYNC_RESULT=")).expect("missing result");serde_json::from_str(line).unwrap()}
#[test]fn managed_workspace_tree_actual_local_and_encrypted_catalog_remain_read_only(){
 let r=fixture_root(true);worker(&r,"init-a");
 let wa=r.join("workspace-a");let wb=r.join("workspace-b");
 fs::create_dir(wa.join("Remote")).unwrap();fs::create_dir(wa.join("Shared")).unwrap();
 write_owned(wa.join("Remote/r.txt"),b"remote original").unwrap();
 write_owned(wa.join("Shared/s.txt"),b"remote shared").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],2);
 worker(&r,"attach-b");
 fs::create_dir(wb.join("Local")).unwrap();fs::create_dir(wb.join("Shared")).unwrap();
 fs::create_dir(wb.join("Empty")).unwrap();
 write_owned(wb.join("Local/l.txt"),b"local unsynced").unwrap();
 write_owned(wb.join("Shared/s.txt"),b"independent local bytes").unwrap();
 let repo_before=own_inventory(&r.join("repo"));
 let state_before=own_inventory(&r.join("state-b"));
 let local_before=own_inventory(&wb);
 let logical_before=worker(&r,"list-a");
 let output=worker(&r,"workspace-selection-union-b");
 assert_eq!(output["first"]["entries"][0]["path"],"Empty");
 assert_eq!(output["first"]["entries"][0]["presence"],"local");
 assert_eq!(output["first"]["entries"][1]["path"],"Local");
 assert_eq!(output["second"]["entries"][0]["path"],"Remote");
 assert_eq!(output["second"]["entries"][0]["presence"],"remote");
 assert_eq!(output["second"]["entries"][1]["presence"],"both");
 assert_eq!(output["shared"]["entries"][0]["path"],"Shared/s.txt");
 assert_eq!(output["shared"]["entries"][0]["presence"],"both");
 assert_eq!(output["local"]["entries"][0]["path"],"Local/l.txt");
 for p in ["first","second","shared","local"]{
  assert_eq!(output[p]["selection_commit"],false);assert_eq!(output[p]["synced_or_deleted"],false);
 }
 assert_eq!(output["preview"]["files"]["local"]["included"],1);
 assert_eq!(output["preview"]["files"]["both"]["included"],1);
 assert_eq!(output["preview"]["files"]["remote"]["excluded"],1);
 assert_eq!(output["preview"]["selection_commit"],false);
 assert_eq!(output["preview"]["synced_or_deleted"],false);
 assert_eq!(output["drift"],true);
 assert_eq!(worker(&r,"list-a"),logical_before);
 assert_eq!(own_inventory(&r.join("repo")),repo_before);
 assert_eq!(own_inventory(&r.join("state-b")),state_before);
 assert_eq!(own_inventory(&wb),local_before);
 assert!(!wb.join("Remote").exists());
 assert!(!wb.join(".cloudsync-managed-state/index.sqlite").exists());
 println!("MANAGED_WORKSPACE_TREE_READ_ONLY root={}",r.display());
}
#[test]fn managed_scoped_file_fixture_preserves_excluded_bytes_and_pending_anchor(){
 let r=fixture_root(true);worker(&r,"init-a");
 let wa=r.join("workspace-a");let wb=r.join("workspace-b");
 for d in ["Included","Excluded"]{fs::create_dir(wa.join(d)).unwrap();write_owned(wa.join(d).join("file.txt"),b"old original").unwrap();}
 assert_eq!(worker(&r,"sync-a")["uploaded"],2);
 worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],2);
 let excluded_b=wb.join("Excluded/file.txt");let included_b=wb.join("Included/file.txt");
 let index=wb.join(".cloudsync-managed-state/index.sqlite");
 let baseline=|path:&Path,key:&str|->(String,String,i64,Option<String>){
   let db=rusqlite::Connection::open_with_flags(path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   db.query_row("SELECT logical_id,digest,size,local_id FROM baseline WHERE k=?1",[key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
 };
 let excluded_anchor=baseline(&index,"excluded/file.txt");let included_anchor=baseline(&index,"included/file.txt");
 // Update A in place with stable path identities. B's scoped file pass may
 // adopt/download Included, but may never observe Excluded content.
 write_owned(wa.join("Included/file.txt"),b"new included remote").unwrap();
 write_owned(wa.join("Excluded/file.txt"),b"new excluded remote").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],2);
 let list_before=worker(&r,"list-a");let repo_before=own_inventory(&r.join("repo"));
 let report=worker(&r,"scoped-files-b");
 assert_eq!(report["local_updates"],1);assert_eq!(report["uploaded"],0);
 assert_eq!(fs::read(&included_b).unwrap(),b"new included remote");
 assert_eq!(fs::read(&excluded_b).unwrap(),b"old original");
 assert_eq!(baseline(&index,"excluded/file.txt"),excluded_anchor);
 assert_ne!(baseline(&index,"included/file.txt"),included_anchor);
 assert_eq!(worker(&r,"list-a"),list_before);assert_eq!(own_inventory(&r.join("repo")),repo_before);
 // A separately owned outbox row is retained if a proposed scope excludes
 // its unresolved operation; no other file or remote catalog is touched.
 let a_index=wa.join(".cloudsync-managed-state/index.sqlite");
 write_owned(wa.join("Excluded/file.txt"),b"excluded local pending").unwrap();
 assert_eq!(worker(&r,"stage-scoped-excluded-a")["staged"],true);
 let pending=||{let db=rusqlite::Connection::open_with_flags(&a_index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
  db.query_row("SELECT body,status FROM upload_outbox WHERE k='excluded/file.txt'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap()};
 let row=pending();let old_anchor=baseline(&a_index,"excluded/file.txt");let repo_before=own_inventory(&r.join("repo"));
 let list_before=worker(&r,"list-a");let local_before=fs::read(wa.join("Excluded/file.txt")).unwrap();
 assert_eq!(worker(&r,"scope-pending-a")["held"],true);
 assert_eq!(pending(),row);assert_eq!(baseline(&a_index,"excluded/file.txt"),old_anchor);
 assert_eq!(fs::read(wa.join("Excluded/file.txt")).unwrap(),local_before);
 assert_eq!(worker(&r,"list-a"),list_before);assert_eq!(own_inventory(&r.join("repo")),repo_before);
 println!("MANAGED_SCOPED_FILE_FIXTURE root={}",r.display());
}
/// Focused independent witness for the fixed-file route's early pending
/// admission fence. Neither a rerun of a two-workspace replacement fixture
/// nor evidence that the shipping engine consumes an active scope.
#[test]fn managed_scoped_fixed_file_pending_fence_preserves_exact_row_and_anchor(){
 let r=fixture_root(true);worker(&r,"init-a");
 let wa=r.join("workspace-a");let excluded=wa.join("Excluded/file.txt");
 fs::create_dir(wa.join("Excluded")).unwrap();
 write_owned(excluded.clone(),b"pending fence anchor").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 write_owned(excluded.clone(),b"pending fence local version").unwrap();
 assert_eq!(worker(&r,"stage-scoped-excluded-a")["staged"],true);
 let state=wa.join(".cloudsync-managed-state");let index=state.join("index.sqlite");
 let read_rows=||{
   let db=rusqlite::Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   let anchor=db.query_row("SELECT logical_id,digest,size,local_id FROM baseline WHERE k='excluded/file.txt'",[],
       |row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,i64>(2)?,row.get::<_,Option<String>>(3)?))).unwrap();
   let pending=db.query_row("SELECT body,status FROM upload_outbox WHERE k='excluded/file.txt'",[],
       |row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).unwrap();
   let outbox_count=db.query_row("SELECT count(*) FROM upload_outbox",[],|row|row.get::<_,i64>(0)).unwrap();
   (anchor,pending,outbox_count)
 };
 let rows=read_rows();assert_eq!(rows.1.1,"pending");assert_eq!(rows.2,1);
 let file_bytes=fs::read(&excluded).unwrap();let file_id=managed_local_security::identity(&excluded,false).unwrap();
 let marker=fs::read(state.join("index-marker.json")).unwrap();
 let catalog=worker(&r,"list-a");let repo=own_inventory(&r.join("repo"));
 assert_eq!(worker(&r,"scope-pending-a")["held"],true);
 assert_eq!(read_rows(),rows);
 assert_eq!(fs::read(&excluded).unwrap(),file_bytes);
 assert_eq!(managed_local_security::identity(&excluded,false).unwrap(),file_id);
 assert_eq!(fs::read(state.join("index-marker.json")).unwrap(),marker);
 assert_eq!(worker(&r,"list-a"),catalog);
 assert_eq!(own_inventory(&r.join("repo")),repo);
 println!("MANAGED_SCOPED_FIXED_FILE_PENDING_FENCE root={}",r.display());
}
#[test]fn managed_scoped_directory_fixture_admits_new_branches_without_excluded_anchors(){
 let r=fixture_root(true);worker(&r,"init-a");
 let wa=r.join("workspace-a");let wb=r.join("workspace-b");
 for d in ["Included","Excluded"]{fs::create_dir(wa.join(d)).unwrap();write_owned(wa.join(d).join("file.txt"),b"old original").unwrap();}
 assert_eq!(worker(&r,"sync-a")["uploaded"],2);
 worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],2);
 let state_b=wb.join(".cloudsync-managed-state");let index=state_b.join("index.sqlite");
 let marker=fs::read(state_b.join("index-marker.json")).unwrap();
 let a_marker=fs::read(wa.join(".cloudsync-managed-state/index-marker.json")).unwrap();
 let dir_anchor=|k:&str|->Option<(String,Option<String>,Option<String>)>{
   use rusqlite::OptionalExtension;
   let db=rusqlite::Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   db.query_row("SELECT path,logical_id,local_id FROM dir_baseline WHERE k=?1",[k],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional().unwrap()
 };
 let file_anchor=|k:&str|->(String,String,i64,Option<String>){
   let db=rusqlite::Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   db.query_row("SELECT logical_id,digest,size,local_id FROM baseline WHERE k=?1",[k],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap()
 };
 let old_dir=dir_anchor("excluded").unwrap();let old_file=file_anchor("excluded/file.txt");
 let excluded_id=managed_local_security::identity(&wb.join("Excluded"),true).unwrap();
 let excluded_file_id=managed_local_security::identity(&wb.join("Excluded/file.txt"),false).unwrap();
 // New remote and local explicit children with transit-only parents.
 fs::create_dir_all(wa.join("RemoteTransit/Included/New")).unwrap();
 fs::create_dir_all(wa.join("RemoteTransit/Omitted")).unwrap();
 write_owned(wa.join("RemoteTransit/Included/New/remote.txt"),b"remote admitted").unwrap();
 write_owned(wa.join("RemoteTransit/Omitted/hidden.txt"),b"remote excluded").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],2);
 fs::create_dir_all(wb.join("LocalTransit/Included/New")).unwrap();
 fs::create_dir_all(wb.join("LocalTransit/Omitted")).unwrap();
 write_owned(wb.join("LocalTransit/Included/New/local.txt"),b"local admitted").unwrap();
 write_owned(wb.join("LocalTransit/Omitted/hidden.txt"),b"local excluded").unwrap();
 let report=worker(&r,"scoped-dirs-b");
 assert_eq!(report["uploaded"],1);assert_eq!(report["downloaded"],1);
 assert!(report["local_directories"].as_u64().unwrap()>0&&report["remote_directories"].as_u64().unwrap()>0);
 assert_eq!(fs::read(wb.join("RemoteTransit/Included/New/remote.txt")).unwrap(),b"remote admitted");
 assert!(!wb.join("RemoteTransit/Omitted").exists());
 assert_eq!(fs::read(wb.join("LocalTransit/Omitted/hidden.txt")).unwrap(),b"local excluded");
 let list=worker(&r,"list-a");let files=list["files"].as_array().unwrap();let dirs=list["directories"].as_array().unwrap();
 assert!(files.iter().any(|f|f["path"]=="LocalTransit/Included/New/local.txt"));
 assert!(!files.iter().any(|f|f["path"]=="LocalTransit/Omitted/hidden.txt"));
 assert!(dirs.iter().any(|d|d["path"]=="LocalTransit/Included/New"));
 assert!(!dirs.iter().any(|d|d["path"]=="LocalTransit"||d["path"]=="LocalTransit/Omitted"));
 assert!(dir_anchor("localtransit").is_none()&&dir_anchor("remotetransit").is_none());
 assert!(dir_anchor("localtransit/included/new").is_some()&&dir_anchor("remotetransit/included/new").is_some());
 assert_eq!(dir_anchor("excluded"),Some(old_dir.clone()));assert_eq!(file_anchor("excluded/file.txt"),old_file);
 assert_eq!(managed_local_security::identity(&wb.join("Excluded"),true).unwrap(),excluded_id);
 assert_eq!(managed_local_security::identity(&wb.join("Excluded/file.txt"),false).unwrap(),excluded_file_id);
 assert_eq!(fs::read(wb.join("Excluded/file.txt")).unwrap(),b"old original");
 assert_eq!(fs::read(state_b.join("index-marker.json")).unwrap(),marker);
 assert_eq!(fs::read(wa.join(".cloudsync-managed-state/index-marker.json")).unwrap(),a_marker);
 // An excluded missing old path is not projected as Missing or a move.
 // Retain its anchors; restore this separately intentional fixture rename.
 let before_move=worker(&r,"list-a");let repo_move=own_inventory(&r.join("repo"));
 fs::rename(wb.join("Excluded"),wb.join("ExcludedMoved")).unwrap();
 assert_eq!(worker(&r,"scope-moved-dir-b")["held"],true);
 assert_eq!(dir_anchor("excluded"),Some(old_dir.clone()));assert_eq!(file_anchor("excluded/file.txt"),old_file);
 assert_eq!(worker(&r,"list-a"),before_move);assert_eq!(own_inventory(&r.join("repo")),repo_move);
 fs::rename(wb.join("ExcludedMoved"),wb.join("Excluded")).unwrap();
 assert_eq!(managed_local_security::identity(&wb.join("Excluded"),true).unwrap(),excluded_id);
 // Existing excluded outbox remains HOLD before any new admitted operation.
 write_owned(wb.join("Excluded/file.txt"),b"excluded pending").unwrap();
 assert_eq!(worker(&r,"stage-scoped-excluded-b")["staged"],true);
 fs::create_dir(wb.join("LocalTransit/Included/MustRemainLocal")).unwrap();
 let pending=||{let db=rusqlite::Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    db.query_row("SELECT body,status FROM upload_outbox WHERE k='excluded/file.txt'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap()};
 let row=pending();let repo=own_inventory(&r.join("repo"));let before_list=worker(&r,"list-a");
 assert_eq!(worker(&r,"scope-pending-dir-b")["held"],true);
 assert_eq!(pending(),row);assert_eq!(dir_anchor("excluded"),Some(old_dir));assert_eq!(file_anchor("excluded/file.txt"),old_file);
 assert_eq!(worker(&r,"list-a"),before_list);assert_eq!(own_inventory(&r.join("repo")),repo);
 assert!(wb.join("LocalTransit/Included/MustRemainLocal").is_dir());
 assert!(dir_anchor("localtransit/included/mustremainlocal").is_none());
 assert_eq!(fs::read(state_b.join("index-marker.json")).unwrap(),marker);
 println!("MANAGED_SCOPED_DIRECTORY_FIXTURE root={}",r.display());
}

#[test]fn managed_scoped_directory_fixture_failed_parent_blocks_descendants(){
 for remote_failure in [true,false]{
   let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
   fs::create_dir(wa.join("Excluded")).unwrap();write_owned(wa.join("Excluded/file.txt"),b"retained").unwrap();
   assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);
   let state_b=wb.join(".cloudsync-managed-state");let index=state_b.join("index.sqlite");let marker=fs::read(state_b.join("index-marker.json")).unwrap();
   fs::create_dir_all(wa.join("RemoteTransit/Included/New")).unwrap();
   write_owned(wa.join("RemoteTransit/Included/New/remote.txt"),b"remote admitted").unwrap();
   assert_eq!(worker(&r,"sync-a")["uploaded"],1);
   fs::create_dir_all(wb.join("LocalTransit/Included/New")).unwrap();
   write_owned(wb.join("LocalTransit/Included/New/local.txt"),b"local admitted").unwrap();
   let failed_path=if remote_failure{"LocalTransit/Included"}else{"RemoteTransit/Included"};
   let report=worker(&r,if remote_failure{"scope-dir-fail-remote-b"}else{"scope-dir-fail-local-b"});
   let list=worker(&r,"list-a");
   let db=rusqlite::Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   let n:i64=db.query_row("SELECT count(*) FROM dir_baseline WHERE k=?1 OR k LIKE ?2",[failed_path.to_lowercase(),format!("{}/%",failed_path.to_lowercase())],|r|r.get(0)).unwrap();
   let files:i64=db.query_row("SELECT count(*) FROM baseline WHERE k LIKE ?1",[format!("{}/%",failed_path.to_lowercase())],|r|r.get(0)).unwrap();
   assert_eq!((n,files),(0,0));
   let outbox:i64=db.query_row("SELECT count(*) FROM upload_outbox WHERE k LIKE ?1",[format!("{}/%",failed_path.to_lowercase())],|r|r.get(0)).unwrap();
   assert_eq!(outbox,0);drop(db);
   if remote_failure{
      assert!(report["deferred"].as_array().unwrap().iter().any(|p|p==failed_path));assert_eq!(report["uploaded"],0);
      assert!(!list["directories"].as_array().unwrap().iter().any(|d|d["path"].as_str().unwrap().starts_with(failed_path)));
      assert!(!list["files"].as_array().unwrap().iter().any(|d|d["path"].as_str().unwrap().starts_with(failed_path)));
      assert_eq!(fs::read(wb.join("LocalTransit/Included/New/local.txt")).unwrap(),b"local admitted");
   }else{
      assert!(report["conflicts"].as_array().unwrap().iter().any(|p|p==failed_path));assert_eq!(report["downloaded"],0);
      assert!(!wb.join("RemoteTransit").exists());
   }
   assert_eq!(fs::read(wb.join("Excluded/file.txt")).unwrap(),b"retained");assert_eq!(fs::read(state_b.join("index-marker.json")).unwrap(),marker);
   println!("MANAGED_SCOPED_PARENT_FAILURE_FIXTURE root={} remote_failure={}",r.display(),remote_failure);
 }
}

#[test]fn managed_scoped_directory_fixture_rejects_implied_admitted_parent_but_allows_transit(){
 let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
 fs::create_dir(wa.join("Excluded")).unwrap();write_owned(wa.join("Excluded/file.txt"),b"retained").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);
 let state_b=wb.join(".cloudsync-managed-state");let index=state_b.join("index.sqlite");
 let marker=fs::read(state_b.join("index-marker.json")).unwrap();
 fs::create_dir_all(wa.join("LegacyImplicit/Child")).unwrap();write_owned(wa.join("LegacyImplicit/Child/legacy.txt"),b"implicit admitted").unwrap();
 assert_eq!(worker(&r,"put-legacy-implicit-a")["status"],"committed");
 // A second old implicit ancestor has one separately typed admitted child.
 fs::create_dir_all(wa.join("LegacyTransit/Omitted")).unwrap();fs::create_dir_all(wa.join("LegacyTransit/Included")).unwrap();
 write_owned(wa.join("LegacyTransit/Omitted/hidden.txt"),b"legacy omitted").unwrap();
 write_owned(wa.join("LegacyTransit/Included/admitted.txt"),b"typed admitted").unwrap();
 assert_eq!(worker(&r,"put-legacy-transit-a")["status"],"committed");
 let list=worker(&r,"list-a");let dirs=list["directories"].as_array().unwrap();
 assert!(!dirs.iter().any(|d|d["path"]=="LegacyImplicit"||d["path"]=="LegacyImplicit/Child"||d["path"]=="LegacyTransit"));
 assert!(dirs.iter().any(|d|d["path"]=="LegacyTransit/Included"));
 let repo=own_inventory(&r.join("repo"));
 assert_eq!(worker(&r,"scoped-implicit-hold-b")["held"],true);
 assert!(!wb.join("LegacyImplicit").exists());assert!(!wb.join("LegacyTransit").exists());
 assert_eq!(worker(&r,"list-a"),list);assert_eq!(own_inventory(&r.join("repo")),repo);
 let report=worker(&r,"scoped-implicit-transit-b");assert_eq!(report["downloaded"],1);
 assert_eq!(fs::read(wb.join("LegacyTransit/Included/admitted.txt")).unwrap(),b"typed admitted");
 assert!(!wb.join("LegacyTransit/Omitted").exists());assert!(!wb.join("LegacyImplicit").exists());
 assert_eq!(worker(&r,"list-a"),list);assert_eq!(own_inventory(&r.join("repo")),repo);
 let db=rusqlite::Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
 let n:i64=db.query_row("SELECT count(*) FROM dir_baseline WHERE k IN ('legacyimplicit','legacyimplicit/child','legacytransit','legacytransit/omitted')",[],|r|r.get(0)).unwrap();
 let yes:i64=db.query_row("SELECT count(*) FROM dir_baseline WHERE k='legacytransit/included' AND logical_id IS NOT NULL",[],|r|r.get(0)).unwrap();
 assert_eq!((n,yes),(0,1));drop(db);
 assert_eq!(fs::read(wb.join("Excluded/file.txt")).unwrap(),b"retained");assert_eq!(fs::read(state_b.join("index-marker.json")).unwrap(),marker);
 println!("MANAGED_SCOPED_IMPLICIT_PARENT_FIXTURE root={}",r.display());
}
#[test]fn managed_active_selection_preflight_fixture_implied_parent_holds_before_record(){
 let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");
 fs::create_dir(wa.join("Included")).unwrap();write_owned(wa.join("Included/file.txt"),b"retained").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 fs::create_dir_all(wa.join("LegacyImplicit/Child")).unwrap();write_owned(wa.join("LegacyImplicit/Child/legacy.txt"),b"implicit data").unwrap();
 assert_eq!(worker(&r,"put-legacy-implicit-a")["status"],"committed");
 let index=wa.join(".cloudsync-managed-state");let marker=fs::read(index.join("index-marker.json")).unwrap();
 let repo=own_inventory(&r.join("repo"));let logical=worker(&r,"list-a");
 let outcome=worker(&r,"active-scope-preflight-hold-a");assert_eq!(outcome["reviewed"],true);assert_eq!(outcome["held"],true);assert_eq!(outcome["published"],false);
 assert_eq!(fs::read(index.join("index-marker.json")).unwrap(),marker);assert_eq!(worker(&r,"list-a"),logical);assert_eq!(own_inventory(&r.join("repo")),repo);
 assert_eq!(fs::read(wa.join("LegacyImplicit/Child/legacy.txt")).unwrap(),b"implicit data");
 assert!(!fs::read_dir(r.join("state-a")).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-managed-active-selection-stage-v1-")));
}

 #[test]fn managed_selected_ack_precommit_fence_rolls_back_baseline_and_exact_outbox(){
   let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");fs::create_dir(wa.join("Included")).unwrap();write_owned(wa.join("Included").join("local.txt"),b"owned rollback source").unwrap();
   let got=worker(&r,"selected-ack-rollback-a");for key in ["rolled_back","outbox_retained","baseline_absent","no_remote_commit"]{assert_eq!(got[key],true)}assert_eq!(fs::read(wa.join("Included").join("local.txt")).unwrap(),b"owned rollback source");
 }
 #[test]fn managed_active_user_confirm_fresh_then_restore_all_without_sync(){
   let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
   for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();fs::create_dir(wb.join(folder)).unwrap();}
   write_owned(wb.join("Excluded").join("remote.txt"),b"remote retained").unwrap();assert_eq!(worker(&r,"sync-b")["uploaded"],1);
   write_owned(wa.join("Included").join("local.txt"),b"admitted local").unwrap();write_owned(wa.join("Included").join("second.txt"),b"not yet requested").unwrap();write_owned(wa.join("Excluded").join("local.txt"),b"local retained").unwrap();
   write_owned(wa.join("root.txt"),b"root file not a folder").unwrap();
   let peer=own_inventory(&wb);let state_b=own_inventory(&r.join("state-b"));let before=worker(&r,"list-a");let got=worker(&r,"active-user-confirm-roundtrip-a");
   for key in ["review_without_index","invalid_confirmation_held","restored_all","restored_without_sync"]{assert_eq!(got[key],true)}assert_eq!(got["active_revision"],2);assert_eq!(got["selected_uploaded"],1);
   assert_eq!(own_inventory(&wb),peer);assert_eq!(own_inventory(&r.join("state-b")),state_b);let after=worker(&r,"list-a");assert_eq!(after["directories"],before["directories"]);assert_eq!(after["files"].as_array().unwrap().len(),2);
   assert_eq!(fs::read(wa.join("Included").join("second.txt")).unwrap(),b"not yet requested");assert_eq!(fs::read(wa.join("Excluded").join("local.txt")).unwrap(),b"local retained");assert!(!wa.join("Excluded").join("remote.txt").exists());
 }
 #[test]fn managed_selected_explicit_route_holds_missing_both_anchor(){
   let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");fs::create_dir(wa.join("Included")).unwrap();
   write_owned(wa.join("Included").join("old.txt"),b"retained previous anchor").unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
   write_owned(wa.join("Included").join("new.txt"),b"fresh target held").unwrap();let got=worker(&r,"selected-explicit-missing-anchor-a");
   assert_eq!(got["held"],true);assert_eq!(got["baseline_retained"],true);assert_eq!(got["target_published"],false);assert_eq!(got["restored_after_missing_anchor"],true);assert_eq!(fs::read(wa.join("Included").join("new.txt")).unwrap(),b"fresh target held");assert!(!wa.join("Included").join("old.txt").exists());
 }
 #[test]fn managed_selected_fresh_batch_same_scope_and_partial_hold(){
   let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
   for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();fs::create_dir(wb.join(folder)).unwrap();}
   write_owned(wa.join("Included").join("local.txt"),b"batch admitted local").unwrap();
   write_owned(wb.join("Included").join("remote.txt"),b"batch admitted remote").unwrap();
   write_owned(wa.join("Excluded").join("local.txt"),b"batch excluded local").unwrap();
   write_owned(wb.join("Excluded").join("remote.txt"),b"batch excluded remote").unwrap();
   assert_eq!(worker(&r,"sync-b")["uploaded"],2);
   let before=worker(&r,"list-a");let peer=own_inventory(&wb);let peer_state=own_inventory(&r.join("state-b"));
   let got=worker(&r,"selected-batch-a");
   assert_eq!(got["unsupported_peer_held"],true);
   assert_eq!(got["full"]["all_initial_fresh_verified"],true);assert_eq!(got["full"]["ordinary_full_sync_complete"],false);
   assert_eq!(got["partial"]["all_initial_fresh_verified"],false);
   assert_eq!(own_inventory(&wb),peer);assert_eq!(own_inventory(&r.join("state-b")),peer_state);
   assert_eq!(fs::read(wa.join("Included").join("local.txt")).unwrap(),b"batch admitted local");
   assert_eq!(fs::read(wa.join("Included").join("remote.txt")).unwrap(),b"batch admitted remote");
   assert_eq!(fs::read(wa.join("Included").join("partial-a.txt")).unwrap(),b"batch partial first");
   assert_eq!(fs::read(wa.join("Included").join("partial-z.txt")).unwrap(),b"batch changed after first");
   assert_eq!(fs::read(wa.join("Excluded").join("local.txt")).unwrap(),b"batch excluded local");assert!(!wa.join("Excluded").join("remote.txt").exists());
   let after=worker(&r,"list-a");assert_eq!(after["directories"],before["directories"]);
   let files=after["files"].as_array().unwrap();assert_eq!(files.len(),4);
   for (path,body) in [("Included/local.txt",b"batch admitted local".as_slice()),("Included/partial-a.txt",b"batch partial first".as_slice())]{
     let item=files.iter().find(|f|f["path"]==path).unwrap();assert_eq!(item["digest"],blake3::hash(body).to_hex().as_str());assert_eq!(item["size"],body.len());
   }
   assert!(!files.iter().any(|f|f["path"]=="Excluded/local.txt"||f["path"]=="Included/partial-z.txt"));
 }
 #[test]fn managed_selected_explicit_route_fresh_only_and_ordinary_guard(){
   for download in [false,true]{
     let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
     for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();fs::create_dir(wb.join(folder)).unwrap();}
     write_owned(wb.join("Excluded").join("remote.txt"),b"remote retained").unwrap();write_owned(wa.join("Excluded").join("local.txt"),b"local retained").unwrap();
     if download{write_owned(wb.join("Included").join("remote.txt"),b"admitted remote").unwrap();}else{write_owned(wa.join("Included").join("local.txt"),b"admitted local").unwrap();}
     assert_eq!(worker(&r,"sync-b")["uploaded"],if download{2}else{1});
     let old=worker(&r,"list-a");let old_peer=own_inventory(&wb);let old_state=own_inventory(&r.join("state-b"));let old_repo=own_inventory(&r.join("repo"));
     let result=worker(&r,if download{"selected-explicit-download-a"}else{"selected-explicit-upload-a"});
     assert_eq!(result["revision"],1);assert_eq!(result["uploaded"],if download{0}else{1});assert_eq!(result["downloaded"],if download{1}else{0});assert_eq!(result["unrestricted_sync"],false);assert_eq!(result["preview_published"],false);
     assert_eq!(fs::read(wa.join("Excluded").join("local.txt")).unwrap(),b"local retained");assert!(!wa.join("Excluded").join("remote.txt").exists());assert_eq!(own_inventory(&wb),old_peer);assert_eq!(own_inventory(&r.join("state-b")),old_state);
     let now=worker(&r,"list-a");assert_eq!(now["directories"],old["directories"]);
     if download{assert_eq!(fs::read(wa.join("Included").join("remote.txt")).unwrap(),b"admitted remote");assert_eq!(now,old);assert_eq!(own_inventory(&r.join("repo")),old_repo);}else{let f=now["files"].as_array().unwrap().iter().find(|f|f["path"]=="Included/local.txt").unwrap();assert_eq!(f["digest"],blake3::hash(b"admitted local").to_hex().as_str());assert_eq!(f["size"],14);}
     let index=wa.join(".cloudsync-managed-state");let db=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();assert_eq!(db.query_row("SELECT COUNT(*) FROM baseline",[],|r|r.get::<_,i64>(0)).unwrap(),1);
     for table in ["pending","upload_outbox","dir_baseline"]{assert_eq!(db.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),0)}
   }
 }
 #[test]fn managed_selected_fresh_remote_download_holds_excluded_sibling(){
   let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
   for folder in ["Included","Excluded"]{fs::create_dir(wb.join(folder)).unwrap();fs::create_dir(wa.join(folder)).unwrap();}
   write_owned(wb.join("Included/remote.txt"),b"admitted remote").unwrap();write_owned(wb.join("Excluded/remote.txt"),b"remote retained").unwrap();write_owned(wa.join("Excluded/local.txt"),b"local retained").unwrap();
   assert_eq!(worker(&r,"sync-b")["uploaded"],2);
   let prior=worker(&r,"list-a");let repo=own_inventory(&r.join("repo"));let peer=own_inventory(&wb);let state_b=own_inventory(&r.join("state-b"));
   let result=worker(&r,"selected-fresh-download-a");assert_eq!(result["downloaded"],1);assert_eq!(result["revision"],1);assert!(result["fences"].as_u64().unwrap()>=7);assert_eq!(result["selected_baseline"],true);assert_eq!(result["excluded_held"],true);assert_eq!(result["sync_activated"],false);
   let admitted=prior["files"].as_array().unwrap().iter().find(|f|f["path"]=="Included/remote.txt").unwrap();let actual=fs::read(wa.join("Included/remote.txt")).unwrap();assert_eq!(actual,b"admitted remote");assert_eq!(admitted["digest"],blake3::hash(&actual).to_hex().as_str());assert_eq!(admitted["size"],actual.len());
   assert_eq!(fs::read(wa.join("Excluded/local.txt")).unwrap(),b"local retained");assert!(!wa.join("Excluded/remote.txt").exists());assert_eq!(worker(&r,"list-a"),prior);assert_eq!(own_inventory(&r.join("repo")),repo);assert_eq!(own_inventory(&wb),peer);assert_eq!(own_inventory(&r.join("state-b")),state_b);
   let index=wa.join(".cloudsync-managed-state");let db=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();let row=db.query_row("SELECT path,logical_id,digest,size FROM baseline",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?))).unwrap();assert_eq!(row.0,"Included/remote.txt");assert_eq!(row.1,admitted["id"].as_str().unwrap());assert_eq!(row.2,blake3::hash(&actual).to_hex().as_str());assert_eq!(row.3,actual.len() as i64);assert_eq!(db.query_row("SELECT COUNT(*) FROM baseline",[],|r|r.get::<_,i64>(0)).unwrap(),1);
   for table in ["pending","upload_outbox","dir_baseline"]{assert_eq!(db.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),0)}
 }
 #[test]fn managed_selected_fresh_local_upload_holds_excluded_sibling(){
   let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
   for folder in ["Included","Excluded"]{fs::create_dir(wb.join(folder)).unwrap();}
   write_owned(wb.join("Excluded/remote.txt"),b"remote retained").unwrap();
   assert_eq!(worker(&r,"sync-b")["uploaded"],1);
   for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();}
   write_owned(wa.join("Included/local.txt"),b"admitted new").unwrap();write_owned(wa.join("Excluded/local.txt"),b"local retained").unwrap();
   let prior=worker(&r,"list-a");let peer=own_inventory(&wb);let result=worker(&r,"selected-fresh-upload-a");
   assert_eq!(result["uploaded"],1);assert_eq!(result["revision"],1);assert!(result["fences"].as_u64().unwrap()>=7);assert_eq!(result["selected_baseline"],true);assert_eq!(result["excluded_held"],true);assert_eq!(result["sync_activated"],false);
   let after=worker(&r,"list-a");assert_eq!(after["directories"],prior["directories"]);let files=after["files"].as_array().unwrap();assert_eq!(files.len(),2);assert!(files.iter().any(|f|f["path"]=="Included/local.txt"));assert_eq!(files.iter().find(|f|f["path"]=="Excluded/remote.txt"),prior["files"].as_array().unwrap().iter().find(|f|f["path"]=="Excluded/remote.txt"));
   assert_eq!(fs::read(wa.join("Included/local.txt")).unwrap(),b"admitted new");assert_eq!(fs::read(wa.join("Excluded/local.txt")).unwrap(),b"local retained");assert!(!wa.join("Excluded/remote.txt").exists());assert_eq!(own_inventory(&wb),peer);
   let index=wa.join(".cloudsync-managed-state");let db=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   assert_eq!(db.query_row("SELECT path FROM baseline",[],|r|r.get::<_,String>(0)).unwrap(),"Included/local.txt");
   for table in ["pending","upload_outbox","dir_baseline"]{assert_eq!(db.query_row(&format!("SELECT COUNT(*) FROM {table}"),[],|r|r.get::<_,i64>(0)).unwrap(),0)}
   // Distinct, explicitly requested owned B read after the transfer and
   // excluded/peer/index invariants have already been observed. It reads
   // actual authenticated payload using the normal Get route, not metadata.
   drop(db);let repo=own_inventory(&r.join("repo"));let state_b=own_inventory(&r.join("state-b"));
   let admitted=files.iter().find(|f|f["path"]=="Included/local.txt").unwrap();let expected=b"admitted new";
   let digest=blake3::hash(expected).to_hex().to_string();assert_eq!(admitted["digest"],digest);assert_eq!(admitted["size"],expected.len());
   let target=wb.join("Included").join("local.txt");assert!(!target.exists());
   let readback=worker(&r,"selected-fresh-upload-read-b");assert_eq!(readback["status"],"materialized");assert_eq!(readback["id"],admitted["id"]);assert_eq!(readback["path"],"Included/local.txt");assert_eq!(readback["size"],expected.len());assert_eq!(readback["generation"],after["profile"]["generation"]);
   let actual=fs::read(&target).unwrap();assert_eq!(actual,expected);assert_eq!(blake3::hash(&actual).to_hex().as_str(),digest);
   let mut expected_peer=peer;expected_peer.push((target.to_string_lossy().into_owned(),digest));expected_peer.sort();assert_eq!(own_inventory(&wb),expected_peer);
   assert_eq!(own_inventory(&r.join("repo")),repo);assert_eq!(own_inventory(&r.join("state-b")),state_b);assert!(!wb.join("Excluded/local.txt").exists());
 }
 #[test]fn managed_selected_pass_witness_short_borrow_and_reopen_fence(){
   let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");
   for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();write_owned(wa.join(folder).join("file.txt"),b"retained").unwrap();}
   assert_eq!(worker(&r,"sync-a")["uploaded"],2);
   let index=wa.join(".cloudsync-managed-state");let marker=fs::read(index.join("index-marker.json")).unwrap();
   let repo=own_inventory(&r.join("repo"));let logical=worker(&r,"list-a");
   let snapshot=||{let db=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
     let mut q=db.prepare("SELECT k,path,logical_id,digest,size,local_id FROM baseline ORDER BY k").unwrap();
     let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,Option<String>>(5)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();rows};
   let before=snapshot();let result=worker(&r,"selected-pass-witness-a");
   for key in ["short_borrow","excluded_held","reopened_epoch_held","revision_drift_held","legacy_all"]{assert_eq!(result[key],true)}assert_eq!(result["sync_activated"],false);
   assert_eq!(snapshot(),before);assert_eq!(fs::read(index.join("index-marker.json")).unwrap(),marker);
   assert_eq!(worker(&r,"list-a"),logical);assert_eq!(own_inventory(&r.join("repo")),repo);
   assert_eq!(fs::read(wa.join("Included/file.txt")).unwrap(),b"retained");assert_eq!(fs::read(wa.join("Excluded/file.txt")).unwrap(),b"retained");
 }
#[test]fn managed_active_selection_store_fixture_no_overwrite_and_reopen(){
 let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");
 for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();write_owned(wa.join(folder).join("file.txt"),b"retained").unwrap();}
 assert_eq!(worker(&r,"sync-a")["uploaded"],2);
 let index=wa.join(".cloudsync-managed-state");let marker=fs::read(index.join("index-marker.json")).unwrap();
 let repo=own_inventory(&r.join("repo"));let logical=worker(&r,"list-a");
 let snapshot=||{let db=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
   let mut q=db.prepare("SELECT k,path,logical_id,digest,size,local_id FROM baseline ORDER BY k").unwrap();
   let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,i64>(4)?,r.get::<_,Option<String>>(5)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();rows};
 let before=snapshot();
 let output=worker(&r,"active-scope-store-a");
 assert_eq!(output["candidate_records"],2);assert_eq!(output["reopened"],true);assert_eq!(output["stale_review_held"],true);assert_eq!(output["old_draft_preserved"],true);assert_eq!(output["unresolved_held"],true);assert_eq!(output["revision_lease_verified"],true);assert_eq!(output["sync_activated"],false);
 assert_eq!(snapshot(),before);assert_eq!(fs::read(index.join("index-marker.json")).unwrap(),marker);
 assert_eq!(worker(&r,"list-a"),logical);assert_eq!(own_inventory(&r.join("repo")),repo);
 assert_eq!(fs::read(wa.join("Included/file.txt")).unwrap(),b"retained");assert_eq!(fs::read(wa.join("Excluded/file.txt")).unwrap(),b"retained");
 println!("MANAGED_ACTIVE_STORE_FIXTURE root={}",r.display());
}

#[test]fn managed_catalog_get_history_proposal_materialize_exact_generations_without_stage_spool(){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b");fs::create_dir(a.parent().unwrap()).unwrap();
 let old=bytes("history exact",1024*1024+17);let current=bytes("current exact",1024*1024+29);let held=bytes("proposal exact",1024*1024+31);write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let initial=worker(&r,"list-a");let generation=initial["profile"]["generation"].as_u64().unwrap();let logical=initial["files"][0]["id"].as_str().unwrap().to_owned();
 write_owned(&a,&current).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);let head=worker(&r,"list-a")["profile"]["generation"].as_u64().unwrap();assert!(head>generation);
 let fixture_file=r.join("catalog-actions-fixture.json");write_owned(&fixture_file,serde_json::to_vec(&serde_json::json!({"generation":generation,"logical":logical})).unwrap()).unwrap();
 write_owned(&a,&held).unwrap();let proposal=worker(&r,"catalog-stale-put-a");assert_eq!(proposal["status"],"conflict_retained");assert_eq!(worker(&r,"list-a")["profile"]["generation"],head);
 fs::write(&fixture_file,serde_json::to_vec(&serde_json::json!({"generation":generation,"logical":logical,"proposal":proposal["proposal"]})).unwrap()).unwrap();
 worker(&r,"attach-b");write_owned(b.join("occupied.bin"),b"outside existing bytes").unwrap();let occupied_id=managed_local_security::identity(&b.join("occupied.bin"),false).unwrap();
 let before=own_inventory(&r.join("repo"));let exported=worker(&r,"catalog-final-actions-b");assert_eq!(exported["get"]["status"],"materialized");assert_eq!(exported["history"]["status"],"history_materialized");assert_eq!(exported["proposal"]["status"],"proposal_materialized");assert_eq!(exported["conflicts_preserved"],true);
 assert_eq!(fs::read(b.join("course/file.txt")).unwrap(),current);assert_eq!(fs::read(b.join("history.bin")).unwrap(),old);assert_eq!(fs::read(b.join("proposal.bin")).unwrap(),held);assert_eq!(fs::read(b.join("occupied.bin")).unwrap(),b"outside existing bytes");assert_eq!(managed_local_security::identity(&b.join("occupied.bin"),false).unwrap(),occupied_id);
 for p in [b.join("course/file.txt"),b.join("history.bin"),b.join("proposal.bin")]{managed_local_security::private_file(&p).unwrap();}
 assert_eq!(fs::read_dir(r.join("state-b/stage")).unwrap().count(),0);for dir in [b.clone(),b.join("course")]{assert!(!fs::read_dir(dir).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-managed-stage-")));}
 assert_eq!(own_inventory(&r.join("repo")),before);println!("MANAGED_CATALOG_ACTIONS_REAL generation={generation} current={head} root={}",r.display());
}
#[test]fn managed_sync_real_two_device_baseline_update_recovery_conflict(){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();fs::create_dir(r.join("workspace-a/empty")).unwrap();
 let first=bytes("first",1024*1024+13);write_owned(&a,&first).unwrap();let first_sync=worker(&r,"sync-a");assert_eq!(first_sync["uploaded"],1);assert_eq!(first_sync["remote_directories"],2);
 let ai=r.join("workspace-a/.cloudsync-managed-state");managed_local_security::private_dir(&ai).unwrap();managed_local_security::ensure_hidden(&ai).unwrap();assert!(ai.join("index.sqlite").is_file());
 assert_eq!(worker(&r,"reserved-put")["rejected"],true);let alias=worker(&r,"reserved-alias");if alias["alias_available"]==true{assert_eq!(alias["rejected"],true);}println!("MANAGED_ALIAS_FIXTURE={alias}");let list=worker(&r,"list-a");assert_eq!(list["files"].as_array().unwrap().len(),1);assert_eq!(list["directories"].as_array().unwrap().len(),2);
 worker(&r,"attach-b");let second=worker(&r,"sync-b");assert_eq!(second["downloaded"],1);assert_eq!(fs::read(&b).unwrap(),first);assert!(r.join("workspace-b/empty").is_dir());managed_local_security::private_file(&b).unwrap();
 let updated=bytes("updated by A",1024*1024+17);write_owned(&a,&updated).unwrap();worker(&r,"interrupt-upload-a");
 let outbox=rusqlite::Connection::open(ai.join("index.sqlite")).unwrap();let n:i64=outbox.query_row("SELECT count(*) FROM upload_outbox WHERE status='pending'",[],|r|r.get(0)).unwrap();assert_eq!(n,1);drop(outbox);
 let physical=own_inventory(&r.join("repo/logical"));assert_eq!(worker(&r,"sync-a")["uploaded"],1);assert_eq!(own_inventory(&r.join("repo/logical")),physical);
 let outbox=rusqlite::Connection::open(ai.join("index.sqlite")).unwrap();let n:i64=outbox.query_row("SELECT count(*) FROM upload_outbox",[],|r|r.get(0)).unwrap();assert_eq!(n,0);drop(outbox);
 let bi=r.join("workspace-b/.cloudsync-managed-state");worker(&r,"interrupt-b");assert!(!b.exists());let pending=rusqlite::Connection::open(bi.join("index.sqlite")).unwrap();let count:i64=pending.query_row("SELECT count(*) FROM pending",[],|r|r.get(0)).unwrap();assert_eq!(count,1);drop(pending);
 assert_eq!(worker(&r,"recover-b-only")["recovered"],true);assert_eq!(fs::read(&b).unwrap(),first);assert_eq!(fs::read_dir(bi.join("history")).unwrap().count(),0);write_owned(&b,b"local edit after independent recovery").unwrap();assert_eq!(fs::read_dir(bi.join("history")).unwrap().count(),0);write_owned(&b,&first).unwrap();
 let repaired=worker(&r,"sync-b");assert_eq!(repaired["local_updates"],1);assert_eq!(fs::read(&b).unwrap(),updated);
 let pending=rusqlite::Connection::open(bi.join("index.sqlite")).unwrap();let count:i64=pending.query_row("SELECT count(*) FROM pending",[],|r|r.get(0)).unwrap();assert_eq!(count,0);drop(pending);
 let history:Vec<_>=fs::read_dir(bi.join("history")).unwrap().map(|e|fs::read(e.unwrap().path()).unwrap()).collect();assert!(history.iter().any(|b|b==&first));
 // Both sides diverge after the last common baseline. No overwrite.
 let aa=bytes("A offline edit",1024*1024+23);let bb=bytes("B offline edit",1024*1024+29);write_owned(&a,&aa).unwrap();write_owned(&b,&bb).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let conflict=worker(&r,"sync-b");assert!(conflict["conflicts"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));assert_eq!(fs::read(&b).unwrap(),bb);
 // Missing local content must not delete remote by default, nor silently advance baseline.
 fs::remove_file(&a).unwrap();let missing=worker(&r,"sync-a");assert!(missing["deferred"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));assert_eq!(worker(&r,"list-a")["files"].as_array().unwrap().len(),1);
 println!("MANAGED_SYNC_REAL root={}",r.display());
}

fn own_inventory(dir:&Path)->Vec<(String,String)>{let mut out=vec![];for e in fs::read_dir(dir).unwrap(){let e=e.unwrap();let p=e.path();if p.is_dir(){out.extend(own_inventory(&p));}else{out.push((p.to_string_lossy().into_owned(),blake3::hash(&fs::read(p).unwrap()).to_hex().to_string()));}}out.sort();out}
// Preview publication has its own pack namespace. A content failure must not
// mutate content objects/catalog/proposals even when an explicit preview pass
// legitimately changes preview metadata for independently readable siblings.
fn content_inventory(repo:&Path)->Vec<(String,String)>{let mut out=vec![];for name in ["logical","catalog-generations","proposals"]{out.extend(own_inventory(&repo.join(name)));}out.sort();out}
#[test]fn a_file_the_repository_cannot_give_out_is_named_and_changes_nothing(){
 let r=fixture_root(true);worker(&r,"init-a");let (wa,wb)=(r.join("workspace-a"),r.join("workspace-b"));let objects=r.join("repo/logical");
 let fresh=|before:&[(String,String)]|{let mut new:Vec<_>=own_inventory(&objects).into_iter().filter(|x|!before.contains(x)).map(|x|PathBuf::from(x.0)).collect();
  new.sort_by_key(|p|std::cmp::Reverse(fs::metadata(p).unwrap().len()));new.remove(0)};
 // Changes the largest stored object of the newest file and returns its bytes.
 let damage=|p:&Path|{let good=fs::read(p).unwrap();let mut bad=good.clone();let at=bad.len()/2;bad[at]^=1;fs::write(p,bad).unwrap();good};
 let unreadable=|v:&serde_json::Value|v["unreadable"].as_object().unwrap().keys().cloned().collect::<Vec<_>>();
 write_owned(wa.join("good.txt"),b"readable content").unwrap();worker(&r,"sync-a");
 let before=own_inventory(&objects);let first=bytes("first version",64*1024);write_owned(wa.join("lost.txt"),&first).unwrap();worker(&r,"sync-a");
 let object=fresh(&before);let good=damage(&object);worker(&r,"attach-b");
 let repo=own_inventory(&r.join("repo"));
 for downloaded in [1,0]{
  let counted=worker(&r,"single-read-normal-b");assert_eq!(counted["original_attempts"],downloaded+1,"corrupt content must not be reread for classification");let pass=&counted["report"];assert_eq!(unreadable(pass),["lost.txt"]);assert_eq!(pass["conflicts"],serde_json::json!([]));assert_eq!(pass["downloaded"],downloaded);
  assert!(!wb.join("lost.txt").exists());assert_eq!(own_inventory(&r.join("repo")),repo);
 }
 assert_eq!(fs::read(wb.join("good.txt")).unwrap(),b"readable content");
 fs::write(&object,good).unwrap();assert_eq!(worker(&r,"sync-b")["downloaded"],1);assert_eq!(fs::read(wb.join("lost.txt")).unwrap(),first);
 // A newer version that cannot be read leaves the local file, and neither its
 // later absence nor another pass reaches the repository.
 let before=own_inventory(&objects);write_owned(wa.join("lost.txt"),bytes("second version",64*1024+1)).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 damage(&fresh(&before));let mut repo=own_inventory(&r.join("repo"));let content=content_inventory(&r.join("repo"));
 let old_id=managed_local_security::identity(&wb.join("lost.txt"),false).unwrap();
 for mode in ["single-read-normal-b","single-read-preview-b","single-read-normal-b"]{
  let counted=worker(&r,mode);if mode=="single-read-normal-b"{assert_eq!(counted["original_attempts"],1,"corrupt replacement must not be reread for classification")}
  let pass=&counted["report"];assert_eq!(unreadable(pass),["lost.txt"],"{mode}: bad version still unreadable");assert_eq!(pass["deferred"],serde_json::json!([]));assert_eq!(pass["conflicts"],serde_json::json!([]));assert_eq!(fs::read(wb.join("lost.txt")).unwrap(),first);assert_eq!(managed_local_security::identity(&wb.join("lost.txt"),false).unwrap(),old_id);
  let index=wb.join(".cloudsync-managed-state");let sql=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();assert_eq!(sql.query_row("SELECT COUNT(*) FROM pending",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(fs::read_dir(index.join("history")).unwrap().count(),0);assert!(!fs::read_dir(&wb).unwrap().any(|e|{let n=e.unwrap().file_name();let n=n.to_string_lossy();n.starts_with(".cloudsync-managed-stage-")||n.starts_with(".cloudsync-managed-quarantine-")}));assert_eq!(content_inventory(&r.join("repo")),content);if mode=="single-read-preview-b"{repo=own_inventory(&r.join("repo"));}else{assert_eq!(own_inventory(&r.join("repo")),repo);}
 }
 fs::remove_file(wb.join("lost.txt")).unwrap();let pass=worker(&r,"sync-b");assert_eq!(pass["uploaded"],0);assert_eq!(own_inventory(&r.join("repo")),repo);
 assert!(worker(&r,"list-a")["files"].as_array().unwrap().iter().any(|f|f["path"]=="lost.txt"));
}

#[test]
fn managed_failed_replacement_retries_then_recovers_without_false_conflict(){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/cold.bin");let b=r.join("workspace-b/cold.bin");
 let old=bytes("first retained generation",262144);let mut new=vec![0u8;262145];let mut random=blake3::Hasher::new();random.update(b"owned nonzero partial before corrupted later crypt frame");random.finalize_xof().fill(&mut new);write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);let id=managed_local_security::identity(&b,false).unwrap();let acl=managed_local_security::acl_fingerprint(&b).unwrap();
 let objects=r.join("repo/logical");let before=own_inventory(&objects);write_owned(&a,&new).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);let mut recent:Vec<_>=own_inventory(&objects).into_iter().filter(|x|!before.contains(x)).map(|x|PathBuf::from(x.0)).collect();recent.sort_by_key(|p|std::cmp::Reverse(fs::metadata(p).unwrap().len()));let object=recent.remove(0);let good=fs::read(&object).unwrap();assert!(good.starts_with(b"RCLONE\0\0"));assert_eq!(wps365_sdk::transform::RcloneCrypt::plaintext_size(good.len()as u64).unwrap(),new.len()as u64,"fixture must be raw encrypted logical data, not a tiny compressed wire");let mut bad=good.clone();let at=32+2*(64*1024+16)+8;assert!(at<bad.len());bad[at]^=1;fs::write(&object,bad).unwrap();let mut repository=own_inventory(&r.join("repo"));let content=content_inventory(&r.join("repo"));
 for mode in ["single-read-normal-b","single-read-preview-b","single-read-normal-b"]{
  let v=worker(&r,mode);if mode=="single-read-normal-b"{assert_eq!(v["original_attempts"],1)}let stage=&v["stage_counts"];assert_eq!(stage["failed_candidate_write_attempts"],1);assert_eq!(stage["failed_candidate_stage_observations"],1);let partial=stage["failed_candidate_stage_bytes"].as_u64().unwrap();assert!(partial>0&&partial<new.len()as u64,"must measure a nonzero incomplete owned stage before cleanup, got {partial}");println!("MANAGED_NONZERO_PARTIAL_REAL mode={mode} before_cleanup_bytes={partial} logical={}",new.len());let report=&v["report"];assert!(report["unreadable"].as_object().unwrap().contains_key("cold.bin"));assert_eq!(report["conflicts"],serde_json::json!([]));assert_eq!(report["local_updates"],0);assert_eq!(managed_local_security::identity(&b,false).unwrap(),id);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);assert_eq!(fs::read(&b).unwrap(),old);assert_eq!(content_inventory(&r.join("repo")),content);if mode=="single-read-preview-b"{repository=own_inventory(&r.join("repo"));}else{assert_eq!(own_inventory(&r.join("repo")),repository);}
  let index=b.parent().unwrap().join(".cloudsync-managed-state");let sql=rusqlite::Connection::open_with_flags(index.join("index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();assert_eq!(sql.query_row("SELECT COUNT(*) FROM pending",[],|r|r.get::<_,i64>(0)).unwrap(),0);assert_eq!(fs::read_dir(index.join("history")).unwrap().count(),0);assert!(!fs::read_dir(b.parent().unwrap()).unwrap().any(|e|{let n=e.unwrap().file_name();let n=n.to_string_lossy();n.starts_with(".cloudsync-managed-stage-")||n.starts_with(".cloudsync-managed-quarantine-")}));
 }
 fs::write(&object,good).unwrap();let repaired=worker(&r,"single-read-normal-b");assert_eq!(repaired["original_attempts"],1);assert_eq!(repaired["report"]["local_updates"],1);assert_eq!(repaired["report"]["unreadable"],serde_json::json!({}));assert_eq!(fs::read(&b).unwrap(),new);let history=b.parent().unwrap().join(".cloudsync-managed-state/history");let archive=fs::read_dir(history).unwrap().map(|e|e.unwrap().path()).find(|p|managed_local_security::identity(p,false).is_ok_and(|x|x==id)).expect("exact old native history object");assert_eq!(managed_local_security::identity(&archive,false).unwrap(),id);assert_eq!(fs::read(&archive).unwrap(),old);
 println!("MANAGED_UNPUBLISHED_RETRY_REAL ordinary/preview/ordinary unreadable; repaired exact old generation archived id={id}");
}
#[test]
fn managed_complete_replacement_sync_fault_and_pending_cas_drift_retain_exact_authority(){
 // Two independent real managed Local owner/repository fixtures; errors are
 // deliberately injected, NOT natural OS fsync or another process's CAS.
 for (mode,drift) in [("single-read-full-sync-fault-b",false),("single-read-full-cas-drift-b",true)]{
  let r=fixture_root(true);worker(&r,"init-a");
  let a=r.join("workspace-a/cold.bin");let b=r.join("workspace-b/cold.bin");let wb=b.parent().unwrap();
  let old=bytes("owned old generation for complete candidate fault",262144);let mut new=vec![0u8;262145];
  let mut random=blake3::Hasher::new();random.update(b"owned complete candidate for post-decode synthetic sync fault");random.finalize_xof().fill(&mut new);
  write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
  worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);
  let old_id=managed_local_security::identity(&b,false).unwrap();
  let acl=managed_local_security::acl_fingerprint(&b).unwrap();
  let baseline=reserved_fixture_baseline(wb);assert_eq!(baseline["pending"],serde_json::json!([]));assert_eq!(baseline["outbox"],serde_json::json!([]));
  write_owned(&a,&new).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
  let repo=own_inventory(&r.join("repo"));let history=wb.join(".cloudsync-managed-state/history");assert_eq!(fs::read_dir(&history).unwrap().count(),0);
  let value=worker(&r,mode);let report=&value["report"];let fault=&value["fault"];let count=&value["stage_counts"];
  assert_eq!(value["original_attempts"],1,"local post-decode failure never reopens repository for classification");
  let wire=value["successful_wire_bytes"].as_u64().unwrap();assert!(wire>=new.len()as u64&&wire<(new.len()+1024*1024)as u64,"real completed authenticated wire size {wire}");
  assert_eq!(report["unreadable"],serde_json::json!({}));assert_eq!(report["conflicts"],serde_json::json!([]));assert_eq!(report["deferred"],serde_json::json!(["cold.bin"]));assert_eq!(report["local_updates"],0);
  assert_eq!(count["failed_candidate_write_attempts"],1);assert_eq!(count["failed_candidate_stage_observations"],1);assert_eq!(count["failed_candidate_stage_bytes"],new.len());
  assert_eq!(fault["bytes"],new.len());assert_eq!(fault["verified_digest"],blake3::hash(&new).to_hex().as_str());assert_eq!(fault["acl"],acl);
  let stage=PathBuf::from(fault["stage"].as_str().unwrap());let stage_id=fault["stage_id"].as_str().unwrap();assert_ne!(stage_id,old_id);
  assert_eq!(managed_local_security::identity(&b,false).unwrap(),old_id);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);assert_eq!(fs::read(&b).unwrap(),old);
  assert_eq!(own_inventory(&r.join("repo")),repo);assert_eq!(fs::read_dir(&history).unwrap().count(),0);
  assert!(!fs::read_dir(wb).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-managed-quarantine-")));
  let now=reserved_fixture_baseline(wb);
  for field in ["files","directories","outbox"]{assert_eq!(now[field],baseline[field]);}
  if drift{
   assert_eq!(fault["cleanup_confirmed"],false);assert!(fault["cleanup_error"].as_str().unwrap().contains("unpublished pending row changed"));
   let changed=fault["pending_after"].as_str().unwrap();assert_ne!(changed,fault["pending_before"].as_str().unwrap());
   assert_eq!(now["pending"],serde_json::json!([["cold.bin",changed]]),"CAS mismatch must retain exact competing body");
   assert_eq!(managed_local_security::identity(&stage,false).unwrap(),stage_id);assert_eq!(managed_local_security::acl_fingerprint(&stage).unwrap(),acl);assert_eq!(fs::read(&stage).unwrap(),new);
   // No restart or synthetic cleanup here: the modified body is foreign
   // evidence to this live operation and its recovery must be separately qualified.
  }else{
   assert_eq!(fault["cleanup_confirmed"],true);assert_eq!(now,baseline);
   assert_eq!(fs::symlink_metadata(&stage).unwrap_err().kind(),std::io::ErrorKind::NotFound);
   assert!(!fs::read_dir(wb).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-managed-stage-")));
   let repaired=worker(&r,"single-read-normal-b");assert_eq!(repaired["original_attempts"],1);assert_eq!(repaired["report"]["local_updates"],1);assert_eq!(repaired["report"]["unreadable"],serde_json::json!({}));assert_eq!(fs::read(&b).unwrap(),new);
   let archive=fs::read_dir(&history).unwrap().map(|e|e.unwrap().path()).find(|p|managed_local_security::identity(p,false).is_ok_and(|x|x==old_id)).expect("exact old native history archive");
   assert_eq!(managed_local_security::identity(&archive,false).unwrap(),old_id);assert_eq!(fs::read(&archive).unwrap(),old);
   let after=reserved_fixture_baseline(wb);assert_eq!(after["pending"],serde_json::json!([]));assert_eq!(after["outbox"],serde_json::json!([]));
  }
  println!("MANAGED_COMPLETE_CANDIDATE_SYNTHETIC_FAULT mode={mode} logical={} wire={wire} stage_id={stage_id} cleanup_confirmed={}",new.len(),fault["cleanup_confirmed"]);
 }
}
#[test]
fn managed_failed_write_does_not_abort_changed_original_or_unknown_restart_stage(){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/cold.bin");let b=r.join("workspace-b/cold.bin");let old=bytes("old fixture",128*1024);write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);write_owned(&a,bytes("new fixture",129*1024)).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let v=worker(&r,"single-read-cleanup-unknown-b");assert_eq!(v["retained"],true);let stage=PathBuf::from(v["stage"].as_str().unwrap());let original=fs::read(&b).unwrap();assert!(original.ends_with(b"external fixture edit"));let partial=fs::read(&stage).unwrap();assert_eq!(partial,b"owned test-only incomplete candidate");
 let after=worker(&r,"single-read-normal-b");assert_eq!(after["report"]["local_updates"],0);assert_eq!(after["report"]["conflicts"],serde_json::json!(["cold.bin"]));assert_eq!(after["original_attempts"],0,"unknown restart must not replay repository content");assert_eq!(managed_local_security::identity(&stage,false).unwrap(),v["stage_id"].as_str().unwrap());assert_eq!(fs::read(&stage).unwrap(),partial);assert_eq!(managed_local_security::identity(&b,false).unwrap(),v["original_id"].as_str().unwrap());assert_eq!(fs::read(&b).unwrap(),original);
}

#[test]
#[ignore="actual 512 MiB managed no-second-repository-read failure phase acceptance"]
fn managed_first_read_origin_local_failure_real_512_no_diagnostic_replay(){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/cold.bin");let b=r.join("workspace-b/cold.bin");
 const SIZE:usize=512*1024*1024;let mut data=vec![0u8;SIZE];let mut generator=blake3::Hasher::new();generator.update(b"synthetic cold independent managed single read fault fixture");generator.finalize_xof().fill(&mut data);
 let expected=blake3::hash(&data);write_owned(&a,&data).unwrap();drop(data);assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");
 let remote=worker(&r,"list-a");assert_eq!(remote["files"][0]["size"],SIZE);assert_eq!(remote["files"][0]["digest"],expected.to_hex().as_str());
 for(mode,attempts,complete)in [("single-read-before-b",0,false),("single-read-write-b",1,false),("single-read-after-b",1,true)]{
  let v=worker(&r,mode);let pass=&v["report"];assert_eq!(v["original_attempts"],attempts, "{mode} should never diagnose by reopening source");assert_eq!(pass["unreadable"],serde_json::json!({}),"local failure must not be called repository corruption");assert_eq!(pass["downloaded"],0);assert!(pass["conflicts"].as_array().unwrap().iter().any(|x|x=="cold.bin"));assert!(!b.exists());
  let n=v["successful_wire_bytes"].as_u64().unwrap();if complete{assert!(n>=SIZE as u64&&n<(SIZE+4*1024*1024)as u64,"verified incompressible wire length {n}")}else{assert_eq!(n,0,"success-only telemetry is not a partial-byte census")}
  assert!(!fs::read_dir(b.parent().unwrap()).unwrap().any(|e|e.unwrap().file_name().to_string_lossy().starts_with(".cloudsync-managed-stage-")));assert_eq!(worker(&r,"list-a"),remote);
  println!("MANAGED_SINGLE_READ_PHASE {mode}: attempts={attempts} successful_wire={n}");
 }
 let v=worker(&r,"single-read-normal-b");assert_eq!(v["original_attempts"],1);assert_eq!(v["report"]["downloaded"],1);assert_eq!(fs::metadata(&b).unwrap().len(),SIZE as u64);assert_eq!(blake3::hash(&fs::read(&b).unwrap()),expected);
 // Independently exercise a late replacement failure with an already verified
 // new candidate and a real old-file history witness; old file must remain.
 let old_id=managed_local_security::identity(&b,false).unwrap();write_owned(&a,bytes("new replacement for late fault",64*1024)).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let v=worker(&r,"single-read-replace-late-b");assert_eq!(v["original_attempts"],1);assert!(v["successful_wire_bytes"].as_u64().unwrap()>0);assert_eq!(v["report"]["unreadable"],serde_json::json!({}));assert_eq!(v["report"]["local_updates"],0);assert!(v["report"]["deferred"].as_array().unwrap().iter().any(|x|x=="cold.bin"));assert_eq!(managed_local_security::identity(&b,false).unwrap(),old_id);assert_eq!(blake3::hash(&fs::read(&b).unwrap()),expected);
 println!("MANAGED_SINGLE_READ_512_REAL logical={SIZE} final_digest={expected} late_replace_attempts=1 root={}",r.display());
}

#[test]fn managed_sync_unknown_and_excluded_outbox_survives_reopen_once(){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();
 let first=bytes("old retained",32768+17);let newer=bytes("new held",32768+29);write_owned(&a,&first).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);assert_eq!(fs::read(&b).unwrap(),first);
 let generation=worker(&r,"list-a")["profile"]["generation"].as_u64().unwrap();let old_objects=own_inventory(&r.join("repo/logical"));
 write_owned(&a,&newer).unwrap();assert_eq!(worker(&r,"stage-before-candidate-a")["staged"],true);
 assert_eq!(own_inventory(&r.join("repo/logical")),old_objects,"stage-only fixture must not create a candidate object");assert_eq!(worker(&r,"list-a")["profile"]["generation"],generation);
 let index=r.join("workspace-a/.cloudsync-managed-state/index.sqlite");
 let row=||{let db=rusqlite::Connection::open(&index).unwrap();let got:Vec<(String,String)>=db.prepare("SELECT body,status FROM upload_outbox ORDER BY k").unwrap().query_map([],|x|Ok((x.get(0)?,x.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();let local_pending:i64=db.query_row("SELECT COUNT(*) FROM pending",[],|x|x.get(0)).unwrap();(got,local_pending)};
 let before=row();assert_eq!(before.0.len(),1);assert_eq!(before.0[0].1,"pending");assert_eq!(before.1,0);
 for mode in ["hold-unknown-upload-a","hold-excluded-upload-a","hold-identity-upload-a"]{
  let held=worker(&r,mode);assert_eq!(held["held"],true);assert_eq!(held["status"],"pending");assert_eq!(held["generation"],generation);assert_eq!(held["body_digest"],blake3::hash(before.0[0].0.as_bytes()).to_hex().to_string());
  assert_eq!(row(),before);assert_eq!(own_inventory(&r.join("repo/logical")),old_objects);assert_eq!(fs::read(&a).unwrap(),newer);assert_eq!(fs::read(&b).unwrap(),first);assert_eq!(worker(&r,"list-a")["profile"]["generation"],generation);
 }
 // A normal new process without the one-shot injected observation represents
 // explicit return to a visible/authorized source; no current default changes.
 let recovered=worker(&r,"sync-a");assert_eq!(recovered["uploaded"],1);assert!(row().0.is_empty());assert_eq!(row().1,0);let final_gen=worker(&r,"list-a")["profile"]["generation"].as_u64().unwrap();assert_eq!(final_gen,generation+1);let final_objects=own_inventory(&r.join("repo/logical"));assert!(old_objects.iter().all(|x|final_objects.contains(x)));
 let again=worker(&r,"sync-a");assert_eq!(again["uploaded"],0);assert_eq!(worker(&r,"list-a")["profile"]["generation"],final_gen);assert_eq!(own_inventory(&r.join("repo/logical")),final_objects);assert!(row().0.is_empty());
 let peer=worker(&r,"sync-b");assert_eq!(peer["local_updates"],1);assert_eq!(fs::read(&b).unwrap(),newer);assert_eq!(fs::read(&a).unwrap(),newer);let history=r.join("workspace-b/.cloudsync-managed-state/history");assert!(fs::read_dir(history).unwrap().any(|e|fs::read(e.unwrap().path()).unwrap()==first));let peer_objects=own_inventory(&r.join("repo/logical"));assert!(old_objects.iter().all(|x|peer_objects.contains(x)));
}

#[test]
fn managed_sync_unknown_frozen_recipe_preserves_prepared_candidate_and_outbox(){
 let r=root();worker(&r,"init-a");
 let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");
 fs::create_dir(a.parent().unwrap()).unwrap();
 let old=bytes("already committed",32768+17);let next=bytes("already prepared",32768+29);
 write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);assert_eq!(fs::read(&b).unwrap(),old);
 let before_generation=worker(&r,"list-a")["profile"]["generation"].as_u64().unwrap();
 let old_objects=own_inventory(&r.join("repo/logical"));
 write_owned(&a,&next).unwrap();
 worker(&r,"interrupt-upload-a"); // existing fixture finishes immutable preparation, not visibility.
 let candidate_objects=own_inventory(&r.join("repo/logical"));
 assert!(candidate_objects.len()>old_objects.len()&&old_objects.iter().all(|x|candidate_objects.contains(x)));
 let catalog=own_inventory(&r.join("repo/catalog-generations"));let receipts=own_inventory(&r.join("repo/proposals"));
 let index=r.join("workspace-a/.cloudsync-managed-state/index.sqlite");
 let row=||{let db=rusqlite::Connection::open(&index).unwrap();
  let out:Vec<(String,String)>=db.prepare("SELECT body,status FROM upload_outbox ORDER BY k").unwrap().query_map([],|x|Ok((x.get(0)?,x.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
  let base:(String,String,i64,String)=db.query_row("SELECT logical_id,digest,size,local_id FROM baseline WHERE path='course/file.txt'",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).unwrap();
  (out,base)
 };
 let good=row();assert_eq!(good.0.len(),1);assert_eq!(good.0[0].1,"pending");
 let mut unknown:serde_json::Value=serde_json::from_str(&good.0[0].0).unwrap();
 let old_digest=unknown["recipe"]["policy_digest"].as_str().unwrap().to_owned();
 let changed=if old_digest=="0".repeat(64){"1".repeat(64)}else{"0".repeat(64)};
 unknown["recipe"]["policy_digest"]=serde_json::Value::String(changed);
 // Deliberate fixture-only mutation of a single synthetic durable row to
 // represent an unrecognized frozen policy. This is NOT a policy activation.
 let bad=serde_json::to_string(&unknown).unwrap();
 {let db=rusqlite::Connection::open(&index).unwrap();assert_eq!(db.execute("UPDATE upload_outbox SET body=?1 WHERE body=?2 AND status='pending'",rusqlite::params![bad,good.0[0].0]).unwrap(),1);}
 let held=row();assert_eq!(held.0,vec![(bad,"pending".to_owned())]);assert_eq!(held.1,good.1);
 for _ in 0..2{
  let report=worker(&r,"sync-a");
  assert_eq!(report["uploaded"],0);assert!(report["deferred"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));
  assert_eq!(row(),held);assert_eq!(worker(&r,"list-a")["profile"]["generation"],before_generation);
  assert_eq!(own_inventory(&r.join("repo/logical")),candidate_objects);
  assert_eq!(own_inventory(&r.join("repo/catalog-generations")),catalog);
  assert_eq!(own_inventory(&r.join("repo/proposals")),receipts);
  assert_eq!(fs::read(&a).unwrap(),next);assert_eq!(fs::read(&b).unwrap(),old);
 }
}

fn check_legacy_recipe_absent_candidate(candidate:bool){
 let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");
 fs::create_dir(a.parent().unwrap()).unwrap();let old=bytes("legacy old committed",32768+17);let next=bytes("legacy pending content",32768+29);
 write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);
 let generation=worker(&r,"list-a")["profile"]["generation"].as_u64().unwrap();assert_eq!(fs::read(&b).unwrap(),old);
 let old_objects=own_inventory(&r.join("repo/logical"));let catalog=own_inventory(&r.join("repo/catalog-generations"));let receipts=own_inventory(&r.join("repo/proposals"));
 write_owned(&a,&next).unwrap();
 worker(&r,if candidate{"interrupt-upload-a"}else{"stage-before-candidate-a"});
 let prepared=own_inventory(&r.join("repo/logical"));
 if candidate{assert!(prepared.len()>old_objects.len()&&old_objects.iter().all(|x|prepared.contains(x)));}else{assert_eq!(prepared,old_objects);}
 assert_eq!(own_inventory(&r.join("repo/catalog-generations")),catalog);assert_eq!(own_inventory(&r.join("repo/proposals")),receipts);
 let index=r.join("workspace-a/.cloudsync-managed-state/index.sqlite");
 let rows=||{let db=rusqlite::Connection::open(&index).unwrap();let rows:Vec<(String,String)>=db.prepare("SELECT body,status FROM upload_outbox ORDER BY k").unwrap().query_map([],|x|Ok((x.get(0)?,x.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();rows};
 let baseline=||{let db=rusqlite::Connection::open(&index).unwrap();let r:(String,String,i64,String)=db.query_row("SELECT logical_id,digest,size,local_id FROM baseline WHERE path='course/file.txt'",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?))).unwrap();r};
 let good=rows();assert_eq!(good.len(),1);assert_eq!(good[0].1,"pending");let original_baseline=baseline();
 let mut expected:serde_json::Value=serde_json::from_str(&good[0].0).unwrap();
 assert!(expected.as_object_mut().unwrap().remove("recipe").unwrap().is_object());
 // Preserve the exact serialized order of every other legacy Upload field.
 // Recipe is the final optional field in the actual persisted struct.
 let cut=good[0].0.rfind(",\"recipe\":").unwrap();let mut legacy=good[0].0[..cut].to_owned();legacy.push('}');
 assert_eq!(serde_json::from_str::<serde_json::Value>(&legacy).unwrap(),expected);
 {let db=rusqlite::Connection::open(&index).unwrap();assert_eq!(db.execute("UPDATE upload_outbox SET body=?1 WHERE body=?2 AND status='pending'",rusqlite::params![legacy,good[0].0]).unwrap(),1);}
 let held=rows();assert_eq!(held,vec![(legacy,"pending".to_owned())]);assert_eq!(baseline(),original_baseline);
 if candidate{
  let report=worker(&r,"sync-a");assert_eq!(report["uploaded"],1);assert!(rows().is_empty());
  assert_eq!(worker(&r,"list-a")["profile"]["generation"],generation+1);
  assert_eq!(own_inventory(&r.join("repo/logical")),prepared,"recovery must not create new encoded bytes");
  let committed_baseline=baseline();assert_eq!(committed_baseline.0,original_baseline.0);assert_eq!(committed_baseline.1,blake3::hash(&next).to_hex().to_string());assert_eq!(committed_baseline.2,next.len() as i64);
  let committed_catalog=own_inventory(&r.join("repo/catalog-generations"));let committed_receipts=own_inventory(&r.join("repo/proposals"));
  assert!(catalog.iter().all(|x|committed_catalog.contains(x)));assert!(receipts.iter().all(|x|committed_receipts.contains(x)));assert_eq!(committed_catalog.len(),catalog.len()+1);assert_eq!(committed_receipts.len(),receipts.len()+1);
  assert_eq!(worker(&r,"sync-a")["uploaded"],0);assert!(rows().is_empty());assert_eq!(baseline(),committed_baseline);
  assert_eq!(worker(&r,"list-a")["profile"]["generation"],generation+1);assert_eq!(own_inventory(&r.join("repo/logical")),prepared);assert_eq!(own_inventory(&r.join("repo/catalog-generations")),committed_catalog);assert_eq!(own_inventory(&r.join("repo/proposals")),committed_receipts);
  assert_eq!(worker(&r,"sync-b")["local_updates"],1);assert_eq!(fs::read(&a).unwrap(),next);assert_eq!(fs::read(&b).unwrap(),next);
  let history=r.join("workspace-b/.cloudsync-managed-state/history");assert!(fs::read_dir(history).unwrap().any(|e|fs::read(e.unwrap().path()).unwrap()==old));
 }else{
  for _ in 0..2{
   let report=worker(&r,"sync-a");assert_eq!(report["uploaded"],0);assert!(report["deferred"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));
   assert_eq!(rows(),held);assert_eq!(baseline(),original_baseline);assert_eq!(worker(&r,"list-a")["profile"]["generation"],generation);
   assert_eq!(own_inventory(&r.join("repo/logical")),prepared);assert_eq!(own_inventory(&r.join("repo/catalog-generations")),catalog);assert_eq!(own_inventory(&r.join("repo/proposals")),receipts);
   assert_eq!(fs::read(&a).unwrap(),next);assert_eq!(fs::read(&b).unwrap(),old);
  }
 }
}
#[test]
fn managed_sync_legacy_recipe_absent_recovers_exact_candidate_once(){check_legacy_recipe_absent_candidate(true);}
#[test]
fn managed_sync_legacy_recipe_absent_without_candidate_holds(){check_legacy_recipe_absent_candidate(false);}

#[test]fn managed_sync_directory_guard_no_resurrection_or_duplicate_rename(){
 let r=root();worker(&r,"init-a");let a=r.join("workspace-a/folder/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();fs::create_dir(r.join("workspace-a/empty")).unwrap();fs::create_dir(r.join("workspace-a/keep")).unwrap();write_owned(&a,b"stable directory content").unwrap();
 worker(&r,"sync-a");worker(&r,"attach-b");worker(&r,"sync-b");let b=r.join("workspace-b/folder/file.txt");assert!(b.is_file()&&r.join("workspace-b/empty").is_dir()&&r.join("workspace-b/keep").is_dir());
 let before=worker(&r,"list-a");let id=before["files"][0]["id"].clone();worker(&r,"delete-empty");let result=worker(&r,"sync-b");assert!(result["deferred"].as_array().unwrap().iter().any(|p|p=="empty"));assert!(r.join("workspace-b/empty").is_dir());assert!(!worker(&r,"list-a")["directories"].as_array().unwrap().iter().any(|d|d["path"]=="empty"));
 worker(&r,"rename-folder");let result=worker(&r,"sync-b");assert!(result["deferred"].as_array().unwrap().iter().any(|p|p=="folder"||p=="folder/file.txt"));assert!(b.exists());assert!(!r.join("workspace-b/moved/file.txt").exists());let after=worker(&r,"list-a");assert_eq!(after["files"][0]["id"],id);assert_eq!(after["files"][0]["path"],"moved/file.txt");assert!(!after["directories"].as_array().unwrap().iter().any(|d|d["path"]=="folder"));
 fs::remove_dir(r.join("workspace-b/keep")).unwrap();write_owned(r.join("workspace-b/independent.txt"),b"unrelated safe path").unwrap();let result=worker(&r,"sync-b");assert!(result["deferred"].as_array().unwrap().iter().any(|p|p=="keep"));assert!(!r.join("workspace-b/keep").exists());let list=worker(&r,"list-a");assert!(list["directories"].as_array().unwrap().iter().any(|d|d["path"]=="keep"));assert!(list["files"].as_array().unwrap().iter().any(|f|f["path"]=="independent.txt"));
 println!("MANAGED_DIR_GUARD_REAL root={}",r.display());
}

#[test]fn managed_sync_local_stable_id_rename_guard_preserves_both_names(){
 let r=root();worker(&r,"init-a");let a=r.join("workspace-a");fs::create_dir(a.join("folder")).unwrap();write_owned(a.join("folder/file.txt"),b"stable parent and child").unwrap();write_owned(a.join("solo.txt"),b"stable individual file").unwrap();
 worker(&r,"sync-a");worker(&r,"attach-b");worker(&r,"sync-b");let before=worker(&r,"list-a");let old_file_id=before["files"].as_array().unwrap().iter().find(|f|f["path"]=="solo.txt").unwrap()["id"].clone();
 fs::rename(a.join("solo.txt"),a.join("renamed-alone.txt")).unwrap();write_owned(a.join("renamed-alone.txt"),b"edited after local rename, same NTFS FileId").unwrap();
 let report=worker(&r,"sync-a");assert!(report["deferred"].as_array().unwrap().iter().any(|p|p=="solo.txt"));let after=worker(&r,"list-a");assert_eq!(after["files"].as_array().unwrap().iter().find(|f|f["path"]=="solo.txt").unwrap()["id"],old_file_id);assert!(!after["files"].as_array().unwrap().iter().any(|f|f["path"]=="renamed-alone.txt"));assert!(a.join("renamed-alone.txt").is_file());
 let b=r.join("workspace-b");fs::rename(b.join("folder"),b.join("moved-folder")).unwrap();write_owned(b.join("independent-new.txt"),b"unrelated safe upload").unwrap();
 let report=worker(&r,"sync-b");assert!(report["deferred"].as_array().unwrap().iter().any(|p|p=="folder"||p=="folder/file.txt"));let after=worker(&r,"list-a");assert!(after["files"].as_array().unwrap().iter().any(|f|f["path"]=="folder/file.txt"));assert!(!after["files"].as_array().unwrap().iter().any(|f|f["path"]=="moved-folder/file.txt"));assert!(!after["directories"].as_array().unwrap().iter().any(|d|d["path"]=="moved-folder"));assert!(after["files"].as_array().unwrap().iter().any(|f|f["path"]=="independent-new.txt"));
 println!("MANAGED_LOCAL_MOVE_GUARD_REAL root={}",r.display());
}
#[test]fn managed_sync_inherited_acl_reverse_update_restart_conflict(){
 let mut nonce=[0u8;8];getrandom::fill(&mut nonce).unwrap();let r=std::env::temp_dir().join(format!("dot-cs-managed-sync-{}-{:x}",std::process::id(),u64::from_le_bytes(nonce)));fs::create_dir(&r).unwrap();managed_local_security::fixture_inherited_workspace(&r.join("workspace-a")).unwrap();fs::create_dir(r.join("workspace-b")).unwrap();worker(&r,"init-a");worker(&r,"attach-b");let a=r.join("workspace-a/ordinary.txt");let b=r.join("workspace-b/ordinary.txt");let first=b"ordinary inherited source";write_owned(&a,first).unwrap();assert!(managed_local_security::private_file(&a).is_err());let acl=managed_local_security::acl_fingerprint(&a).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);assert_eq!(worker(&r,"sync-b")["downloaded"],1);assert_eq!(fs::read(&b).unwrap(),first);let second=b"second remote content";write_owned(&b,second).unwrap();assert_eq!(worker(&r,"sync-b")["uploaded"],1);
 {let _writer=fs::OpenOptions::new().write(true).open(&a).unwrap();let locked=worker(&r,"sync-a");assert!(locked["deferred"].as_array().unwrap().iter().any(|x|x=="ordinary.txt"));assert_eq!(fs::read(&a).unwrap(),first);assert!(!fs::read_dir(a.parent().unwrap()).unwrap().filter_map(|e|e.ok()).any(|e|e.file_name().to_string_lossy().starts_with(".cloudsync-managed-stage-")));}
 let result=worker(&r,"sync-a");assert_eq!(result["local_updates"],1);assert_eq!(fs::read(&a).unwrap(),second);assert_eq!(managed_local_security::acl_fingerprint(&a).unwrap(),acl);let history=r.join("workspace-a/.cloudsync-managed-state/history");assert!(fs::read_dir(&history).unwrap().any(|e|{let p=e.unwrap().path();managed_local_security::private_file(&p).is_ok()&&fs::read(p).unwrap()==first}));
 let third=b"third remote content after interrupted move";write_owned(&b,third).unwrap();assert_eq!(worker(&r,"sync-b")["uploaded"],1);worker(&r,"interrupt-inherited-a");assert!(!a.exists());worker(&r,"recover-a-only");assert!(!fs::read_dir(a.parent().unwrap()).unwrap().any(|e|{let n=e.unwrap().file_name();let n=n.to_string_lossy();n.starts_with(".cloudsync-managed-stage-")||n.starts_with(".cloudsync-managed-quarantine-")}));assert_eq!(fs::read(&a).unwrap(),second);assert_eq!(managed_local_security::acl_fingerprint(&a).unwrap(),acl);let snapshot=own_inventory(&history);write_owned(&a,b"edited restored original").unwrap();assert_eq!(own_inventory(&history),snapshot);write_owned(&a,second).unwrap();assert_eq!(worker(&r,"sync-a")["local_updates"],1);assert_eq!(fs::read(&a).unwrap(),third);assert_eq!(managed_local_security::acl_fingerprint(&a).unwrap(),acl);
 let fourth=b"fourth update with occupied target";write_owned(&b,fourth).unwrap();assert_eq!(worker(&r,"sync-b")["uploaded"],1);worker(&r,"interrupt-inherited-a");write_owned(&a,b"independent local conflict").unwrap();let result=worker(&r,"sync-a");assert!(result["conflicts"].as_array().unwrap().iter().any(|x|x=="ordinary.txt"));assert_eq!(fs::read(&a).unwrap(),b"independent local conflict");assert_eq!(fs::read(&b).unwrap(),fourth);assert_eq!(managed_local_security::acl_fingerprint(&a).unwrap(),acl);let held:Vec<_>=fs::read_dir(a.parent().unwrap()).unwrap().filter_map(|e|{let e=e.unwrap();let n=e.file_name();let n=n.to_string_lossy();if n.starts_with(".cloudsync-managed-stage-")||n.starts_with(".cloudsync-managed-quarantine-"){assert_eq!(managed_local_security::acl_fingerprint(&e.path()).unwrap(),acl);Some(fs::read(e.path()).unwrap())}else{None}}).collect();assert_eq!(held.len(),2);assert!(held.iter().any(|x|x.as_slice()==third)&&held.iter().any(|x|x.as_slice()==fourth));println!("MANAGED_INHERITED_ACL_REAL root={}",r.display());
}
#[test]fn managed_sync_first_upload_move_recovered_identity_never_duplicates(){
 let r=root();worker(&r,"init-a");let a=r.join("workspace-a");let first=a.join("first-new.txt");let moved=a.join("renamed-new.txt");write_owned(&first,b"first ever uploaded candidate").unwrap();let file_id=managed_local_security::identity(&first,false).unwrap();worker(&r,"interrupt-first-upload-a");fs::rename(&first,&moved).unwrap();write_owned(&moved,b"renamed and edited before receipt").unwrap();assert_eq!(managed_local_security::identity(&moved,false).unwrap(),file_id);write_owned(a.join("independent.txt"),b"unrelated new file").unwrap();
 for _ in 0..2{let report=worker(&r,"sync-a");assert!(report["deferred"].as_array().unwrap().iter().any(|p|p=="first-new.txt"));let list=worker(&r,"list-a");assert!(list["files"].as_array().unwrap().iter().any(|f|f["path"]=="first-new.txt"));assert!(list["files"].as_array().unwrap().iter().any(|f|f["path"]=="independent.txt"));assert!(!list["files"].as_array().unwrap().iter().any(|f|f["path"]=="renamed-new.txt"));assert_eq!(fs::read(&moved).unwrap(),b"renamed and edited before receipt");assert!(!first.exists());}
 let db=rusqlite::Connection::open(a.join(".cloudsync-managed-state/index.sqlite")).unwrap();let anchor:String=db.query_row("SELECT local_id FROM baseline WHERE path='first-new.txt'",[],|r|r.get(0)).unwrap();assert_eq!(anchor,file_id);let count:i64=db.query_row("SELECT count(*) FROM upload_outbox",[],|r|r.get(0)).unwrap();assert_eq!(count,0);println!("MANAGED_FIRST_UPLOAD_MOVE_REAL root={}",r.display());
}
#[test]fn managed_private_history_hardlink_reparse_refuses_then_recovers(){
 let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();let first=b"private original bytes";let second=b"new remote after original hardlink";let third=b"third remote after legacy history interruption";write_owned(&a,first).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);assert_eq!(worker(&r,"sync-b")["downloaded"],1);let acl=managed_local_security::acl_fingerprint(&b).unwrap();managed_local_security::private_file(&b).unwrap();let alias=r.join("outside-own-workspace-alias.bin");fs::hard_link(&b,&alias).unwrap();write_owned(&a,second).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);let result=worker(&r,"sync-b");assert!(result["deferred"].as_array().unwrap().iter().any(|x|x=="course/file.txt")||result["conflicts"].as_array().unwrap().iter().any(|x|x=="course/file.txt"));assert_eq!(fs::read(&b).unwrap(),first);assert_eq!(fs::read(&alias).unwrap(),first);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);
 let history=r.join("workspace-b/.cloudsync-managed-state/history");assert_eq!(fs::read_dir(&history).unwrap().count(),0);fs::remove_file(&alias).unwrap();assert_eq!(worker(&r,"sync-b")["local_updates"],1);assert_eq!(fs::read(&b).unwrap(),second);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);let old_archive=fs::read_dir(&history).unwrap().next().unwrap().unwrap().path();let _single=managed_local_security::private_archive_locked(&old_archive).unwrap();drop(_single);assert_eq!(fs::read(&old_archive).unwrap(),first);write_owned(&b,b"unrelated active edit").unwrap();assert_eq!(fs::read(&old_archive).unwrap(),first);write_owned(&b,second).unwrap();
 // Legacy journal compatibility: modified older installations may contain a
 // moved-inode history. Reject aliased or reparse archive reads without touching it.
 write_owned(&a,third).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"interrupt-legacy-b");assert!(!b.exists());let legacy=fs::read_dir(&history).unwrap().map(|e|e.unwrap().path()).find(|p|fs::read(p).unwrap()==second).unwrap();let legacy_acl=managed_local_security::acl_fingerprint(&legacy).unwrap();fs::hard_link(&legacy,&alias).unwrap();assert!(managed_local_security::private_archive_locked(&legacy).is_err());let result=worker(&r,"sync-b");assert!(result["conflicts"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));assert!(!b.exists());assert_eq!(fs::read(&alias).unwrap(),second);assert_eq!(fs::read(&legacy).unwrap(),second);fs::remove_file(&alias).unwrap();
 let held=history.join("fixture-held-original.bin");fs::rename(&legacy,&held).unwrap();match std::os::windows::fs::symlink_file(&held,&legacy){Ok(())=>{assert!(managed_local_security::private_archive_locked(&legacy).is_err());let result=worker(&r,"sync-b");assert!(result["conflicts"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));assert!(!b.exists());assert_eq!(fs::read(&held).unwrap(),second);fs::remove_file(&legacy).unwrap();println!("MANAGED_LEGACY_REPARSE_REAL=blocked")},Err(e)=>{println!("MANAGED_LEGACY_REPARSE_NA={:?}",e.kind());assert!(!legacy.exists())}}fs::rename(&held,&legacy).unwrap();assert_eq!(managed_local_security::acl_fingerprint(&legacy).unwrap(),legacy_acl);let held_result=worker(&r,"sync-b");assert!(held_result["conflicts"].as_array().unwrap().iter().any(|p|p=="course/file.txt"));assert!(!b.exists());assert_eq!(fs::read(&legacy).unwrap(),second);cloudsync_engine::moves::rename_no_replace(&legacy,&b).unwrap();worker(&r,"recover-b-only");assert_eq!(fs::read(&b).unwrap(),second);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),legacy_acl);let snap=own_inventory(&history);write_owned(&b,b"restored edited private bytes").unwrap();assert_eq!(own_inventory(&history),snap);write_owned(&b,second).unwrap();assert_eq!(worker(&r,"sync-b")["local_updates"],1);assert_eq!(fs::read(&b).unwrap(),third);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),legacy_acl);println!("MANAGED_PRIVATE_HISTORY_REAL root={}",r.display());
}
#[test]fn managed_private_unprotected_acl_preserves_exact_inherited_descriptor(){
 let mut nonce=[0u8;8];getrandom::fill(&mut nonce).unwrap();let r=std::env::temp_dir().join(format!("dot-cs-managed-sync-{}-{:x}",std::process::id(),u64::from_le_bytes(nonce)));fs::create_dir(&r).unwrap();managed_local_security::create_private(&r.join("workspace-a")).unwrap();fs::create_dir(r.join("workspace-b")).unwrap();worker(&r,"init-a");worker(&r,"attach-b");let a=r.join("workspace-a/original.txt");let b=r.join("workspace-b/original.txt");write_owned(&a,b"private inherited original").unwrap();let acl=managed_local_security::acl_fingerprint(&a).unwrap();{let f=managed_local_security::private_archive_locked(&a).unwrap();assert!(!managed_local_security::acl_is_protected(&f).unwrap());}assert_eq!(worker(&r,"sync-a")["uploaded"],1);assert_eq!(worker(&r,"sync-b")["downloaded"],1);write_owned(&b,b"remote updated private inherited").unwrap();assert_eq!(worker(&r,"sync-b")["uploaded"],1);let result=worker(&r,"sync-a");assert_eq!(result["local_updates"],1);assert_eq!(fs::read(&a).unwrap(),fs::read(&b).unwrap());assert_eq!(managed_local_security::acl_fingerprint(&a).unwrap(),acl);let history=r.join("workspace-a/.cloudsync-managed-state/history");let old=fs::read_dir(&history).unwrap().next().unwrap().unwrap().path();{let _locked=managed_local_security::private_archive_locked(&old).unwrap();}assert_eq!(fs::read(&old).unwrap(),b"private inherited original");println!("MANAGED_PRIVATE_INHERITED_REAL root={}",r.display());
}

#[test]fn local_apply_reserved_workspace_names_preserve_unknown_content()->anyhow::Result<()> {
 let t=tempfile::Builder::new().prefix("dot-cs-localapply-scope-guard-").tempdir()?;
 let work=t.path().join("work");fs::create_dir(&work)?;let work=managed_local_security::existing_dir(&work)?;
 let id="b".repeat(64);let binding=super::Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
 let auth=super::ProfileAuthority{family:None,workspace:work.clone(),workspace_id:managed_local_security::identity(&work,true)?,repo:t.path().join("repo"),repo_id:id.clone(),binding:binding.clone(),state:None,allow_init:false};
 let ordinary=format!(".cloudsync-localapply-stage-{}.tmp","a".repeat(63));write_owned(work.join(&ordinary),b"ordinary user bytes")?;
 let (files,_)=super::managed_sync::scan_workspace(&auth)?;assert!(files.values().any(|p|p==&ordinary));assert!(auth.scope(&binding,&id,&ordinary));assert_eq!(super::workspace_target(&auth,&ordinary,false)?,work.join(&ordinary));
 fs::create_dir(work.join("nested"))?;
 let names=[format!(".cloudsync-localapply-stage-{}.tmp","A".repeat(64)),format!("nested/.cloudsync-localapply-quarantine-{}.tmp","b".repeat(64))];
 for name in names {let file=work.join(&name);write_owned(&file,b"unknown user bytes - retain")?;assert!(super::reserved_index(&name));assert!(!auth.scope(&binding,&id,&name));assert!(super::workspace_target(&auth,&name,false).is_err());assert!(super::safe_workspace_canonical(&auth,&file).is_err());
  let error=super::managed_sync::scan_workspace(&auth).unwrap_err().to_string();assert!(error.contains("file retained"));assert_eq!(fs::read(&file)?,b"unknown user bytes - retain");fs::remove_file(&file)?;
 }
 let ns=work.join(".cloudsync-localapply-history-v2");fs::create_dir(&ns)?;let file=ns.join("notes.txt");write_owned(&file,b"unknown directory bytes")?;assert!(!auth.scope(&binding,&id,".cloudsync-localapply-history-v2/notes.txt"));assert!(super::workspace_target(&auth,".cloudsync-localapply-history-v2/notes.txt",false).is_err());assert!(super::managed_sync::scan_workspace(&auth).is_err());assert_eq!(fs::read(&file)?,b"unknown directory bytes");assert_eq!(fs::read(work.join(&ordinary))?,b"ordinary user bytes");Ok(())
}
 #[test]fn managed_sync_real_rename_unknown_preserves_pending_and_versions(){for (mode,published) in [("unknown-old-moved-b",false),("unknown-new-published-b",true)]{check_rename_unknown(mode,published,false);}}
 #[test]fn managed_sync_recovery_rename_unknown_preserves_pending(){check_rename_unknown("unknown-old-moved-b",false,true);}
 fn check_rename_unknown(mode:&str,published:bool,recovery_fault:bool){
   let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();
   let first=bytes("old rollback retained",8195);let newer=bytes("new stage retained",8201);write_owned(&a,&first).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);assert_eq!(fs::read(&b).unwrap(),first);
   let old_id=managed_local_security::identity(&b,false).unwrap();let acl=managed_local_security::acl_fingerprint(&b).unwrap();let index=r.join("workspace-b/.cloudsync-managed-state/index.sqlite");
   let inspect=||{let db=rusqlite::Connection::open(&index).unwrap();let base:(String,i64,Option<String>)=db.query_row("SELECT digest,size,local_id FROM baseline WHERE path='course/file.txt'",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).unwrap();let rows:Vec<String>=db.prepare("SELECT body FROM pending ORDER BY k").unwrap().query_map([],|x|x.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();(base,rows)};
   let baseline=inspect().0;write_owned(&a,&newer).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);let gen=worker(&r,"list-a")["profile"]["generation"].clone();let objects=own_inventory(&r.join("repo/logical"));
   let result=worker(&r,mode);assert_eq!(result["local_updates"],0);assert_eq!(result["uploaded"],0);assert!(result["deferred"].as_array().unwrap().iter().any(|x|x=="course/file.txt"));assert!(!result["conflicts"].as_array().unwrap().iter().any(|x|x=="course/file.txt"));
   let held=inspect();assert_eq!(held.0,baseline);assert_eq!(held.1.len(),1);let row:serde_json::Value=serde_json::from_str(&held.1[0]).unwrap();assert_eq!(row["path"],"course/file.txt");assert_eq!(row["acl"]["original_id"],old_id);assert_eq!(row["acl"]["fingerprint"],acl);let stage_id=row["acl"]["stage_id"].as_str().unwrap();assert_ne!(stage_id,old_id);let op=row["op"].as_str().unwrap();let stage=b.parent().unwrap().join(format!(".cloudsync-managed-stage-{op}.tmp"));let q=b.parent().unwrap().join(format!(".cloudsync-managed-quarantine-{op}.tmp"));
   assert_eq!(managed_local_security::identity(&q,false).unwrap(),old_id);assert_eq!(managed_local_security::acl_fingerprint(&q).unwrap(),acl);assert_eq!(fs::read(&q).unwrap(),first);
   let history=r.join("workspace-b/.cloudsync-managed-state/history");let archives:Vec<_>=fs::read_dir(&history).unwrap().map(|e|e.unwrap().path()).collect();assert_eq!(archives.len(),0);let history_before=own_inventory(&history);
   if published{assert_eq!(managed_local_security::identity(&b,false).unwrap(),stage_id);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);assert_eq!(fs::read(&b).unwrap(),newer);assert_eq!(fs::symlink_metadata(&stage).unwrap_err().kind(),std::io::ErrorKind::NotFound);}else{assert_eq!(fs::symlink_metadata(&b).unwrap_err().kind(),std::io::ErrorKind::NotFound);assert_eq!(managed_local_security::identity(&stage,false).unwrap(),stage_id);assert_eq!(managed_local_security::acl_fingerprint(&stage).unwrap(),acl);assert_eq!(fs::read(&stage).unwrap(),newer);}
   assert_eq!(own_inventory(&r.join("repo/logical")),objects);assert_eq!(worker(&r,"list-a")["profile"]["generation"],gen);assert_eq!(inspect(),held);
   if recovery_fault{
    assert!(!published);let result=worker(&r,"unknown-recovery-restore-b");for field in ["uploaded","downloaded","local_updates"]{assert_eq!(result[field],0);}assert!(result["deferred"].as_array().unwrap().iter().any(|x|x=="course/file.txt"));assert!(!result["conflicts"].as_array().unwrap().iter().any(|x|x=="course/file.txt"));
    assert_eq!(managed_local_security::identity(&b,false).unwrap(),old_id);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);assert_eq!(fs::read(&b).unwrap(),first);assert_eq!(fs::symlink_metadata(&q).unwrap_err().kind(),std::io::ErrorKind::NotFound);assert_eq!(managed_local_security::identity(&stage,false).unwrap(),stage_id);assert_eq!(managed_local_security::acl_fingerprint(&stage).unwrap(),acl);assert_eq!(fs::read(&stage).unwrap(),newer);assert_eq!(inspect(),held);assert_eq!(own_inventory(&history),history_before);assert_eq!(worker(&r,"list-a")["profile"]["generation"],gen);assert_eq!(own_inventory(&r.join("repo/logical")),objects);
   }
   assert_eq!(worker(&r,"recover-b-only")["recovered"],true);assert!(inspect().1.is_empty());assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);if published{let archived=history.join(format!("{op}.bin"));assert_eq!(managed_local_security::identity(&archived,false).unwrap(),old_id);assert_eq!(fs::read(&archived).unwrap(),first);}else{assert_eq!(own_inventory(&history),history_before);}
   if recovery_fault{assert_eq!(fs::symlink_metadata(&stage).unwrap_err().kind(),std::io::ErrorKind::NotFound);assert_eq!(fs::symlink_metadata(&q).unwrap_err().kind(),std::io::ErrorKind::NotFound);}
   if published{assert_eq!(managed_local_security::identity(&b,false).unwrap(),stage_id);assert_eq!(fs::read(&b).unwrap(),newer);assert_eq!(inspect().0,(blake3::hash(&newer).to_hex().to_string(),newer.len() as i64,Some(stage_id.to_owned())));}else{assert_eq!(managed_local_security::identity(&b,false).unwrap(),old_id);assert_eq!(fs::read(&b).unwrap(),first);assert_eq!(inspect().0,baseline);assert_eq!(worker(&r,"sync-b")["local_updates"],1);assert_eq!(fs::read(&b).unwrap(),newer);}
   let final_state=inspect();assert!(final_state.1.is_empty());assert_eq!(final_state.0.0,blake3::hash(&newer).to_hex().to_string());assert_eq!(final_state.0.1,newer.len() as i64);let final_id=managed_local_security::identity(&b,false).unwrap();assert_eq!(final_state.0.2.as_deref(),Some(final_id.as_str()));let final_history=own_inventory(&history);assert!(history_before.iter().all(|x|final_history.contains(x)));let final_history_ids:Vec<_>=final_history.iter().map(|(p,_)|managed_local_security::identity(Path::new(p),false).unwrap()).collect();let again=worker(&r,"sync-b");for field in ["uploaded","downloaded","local_updates"]{assert_eq!(again[field],0);}for field in ["conflicts","deferred"]{assert!(!again[field].as_array().unwrap().iter().any(|x|x=="course/file.txt"));}assert_eq!(worker(&r,"list-a")["profile"]["generation"],gen);assert_eq!(own_inventory(&r.join("repo/logical")),objects);assert_eq!(inspect(),final_state);assert_eq!(managed_local_security::identity(&b,false).unwrap(),final_id);assert_eq!(fs::read(&b).unwrap(),newer);assert_eq!(own_inventory(&history),final_history);assert_eq!(final_history.iter().map(|(p,_)|managed_local_security::identity(Path::new(p),false).unwrap()).collect::<Vec<_>>(),final_history_ids);
 }

// The old fixture assumed the managed registration did not yet have a work
// directory. Verify the *existing* owner-qualified root, never recreate it or
// treat a nested reserved-looking path as a second legitimate work directory.
fn reserved_fixture_new_sentinel(path:&Path,bytes:&[u8])->String{
 use std::io::Write;
 assert!(fs::symlink_metadata(path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
 let mut f=fs::OpenOptions::new().create_new(true).write(true).open(path).unwrap();f.write_all(bytes).unwrap();f.sync_all().unwrap();drop(f);
 managed_local_security::ordinary(path,false).unwrap();managed_local_security::identity(path,false).unwrap()
}
fn reserved_fixture_assert_no_change(before:&serde_json::Value,after:&serde_json::Value){
 assert_eq!(after["profile"]["generation"],before["profile"]["generation"]);
 assert_eq!(after["files"],before["files"]);assert_eq!(after["directories"],before["directories"]);
}
// The logical baseline/outbox state, not raw SQLite WAL file bytes, must be
// unchanged on the rejected pass. No repair or writes through this connection.
fn reserved_fixture_baseline(root:&Path)->serde_json::Value{
 let db=rusqlite::Connection::open_with_flags(root.join(".cloudsync-managed-state/index.sqlite"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
 let files:Vec<(String,String,String,String,i64,Option<String>)>=db.prepare("SELECT k,path,logical_id,digest,size,local_id FROM baseline ORDER BY k").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
 let dirs:Vec<(String,String,Option<String>,Option<String>)>=db.prepare("SELECT k,path,logical_id,local_id FROM dir_baseline ORDER BY k").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
 let pending:Vec<(String,String)>=db.prepare("SELECT k,body FROM pending ORDER BY k").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
 let outbox:Vec<(String,String,String)>=db.prepare("SELECT k,body,status FROM upload_outbox ORDER BY k").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
 serde_json::json!({"files":files,"directories":dirs,"pending":pending,"outbox":outbox})
}
#[test]
fn managed_sync_skips_reserved_work_components_without_losing_valid_paths(){
 let r=root();worker(&r,"init-a");
 assert!(super::reserved_index(".cloudsync-work"));
 assert!(super::reserved_index("nested/.CLOUDSYNC-WORK/index.bin"));
 assert!(!super::reserved_index("nested/.cloudsync-work-near/index.bin"));
 let a=r.join("workspace-a");let b=r.join("workspace-b");let a_owner=worker(&r,"reserved-owner-a");assert_eq!(a_owner["owner_verified"],true);
 let a_work=a.join(".cloudsync-work");assert_eq!(managed_local_security::identity(&a_work,true).unwrap(),a_owner["work_id"].as_str().unwrap());
 let old=bytes("already published ordinary",256);reserved_fixture_new_sentinel(&a.join("ordinary.txt"),&old);
 assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let before=worker(&r,"list-a");let original=&before["files"].as_array().unwrap()[0];let original_id=original["id"].clone();
 let sentinel=bytes("private synthetic reserved component",83);let root_private=a_work.join("fixture-reserved-root-sentinel.bin");let sentinel_id=reserved_fixture_new_sentinel(&root_private,&sentinel);
 let near=a.join("nested/.cloudsync-work-near/near.txt");fs::create_dir_all(near.parent().unwrap()).unwrap();let near_bytes=bytes("legitimate near name",64);reserved_fixture_new_sentinel(&near,&near_bytes);
 let later=bytes("ordinary next",128);reserved_fixture_new_sentinel(&a.join("later.txt"),&later);
 let synced=worker(&r,"sync-a");assert_eq!(synced["uploaded"],2);assert!(synced["conflicts"].as_array().unwrap().is_empty());assert!(synced["deferred"].as_array().unwrap().is_empty());
 let catalog=worker(&r,"list-a");let files=catalog["files"].as_array().unwrap();
 assert_eq!(files.len(),3);assert!(files.iter().any(|v|v["path"]=="ordinary.txt"&&v["id"]==original_id));assert!(files.iter().any(|v|v["path"]=="later.txt"));assert!(files.iter().any(|v|v["path"]=="nested/.cloudsync-work-near/near.txt"));
 for row in files.iter().chain(catalog["directories"].as_array().unwrap().iter()){assert!(!super::reserved_index(row["path"].as_str().unwrap()));}
 assert_eq!(worker(&r,"reserved-owner-a"),a_owner);assert_eq!(fs::read(&root_private).unwrap(),sentinel);assert_eq!(managed_local_security::identity(&root_private,false).unwrap(),sentinel_id);assert_eq!(fs::read(a.join("ordinary.txt")).unwrap(),old);
 worker(&r,"attach-b");let b_owner=worker(&r,"reserved-owner-b");assert_eq!(b_owner["owner_verified"],true);let b_work=b.join(".cloudsync-work");assert_eq!(managed_local_security::identity(&b_work,true).unwrap(),b_owner["work_id"].as_str().unwrap());assert_ne!(a_owner["work_id"],b_owner["work_id"]);
 let downloaded=worker(&r,"sync-b");assert_eq!(downloaded["downloaded"],3);assert!(downloaded["conflicts"].as_array().unwrap().is_empty());
 assert_eq!(fs::read(b.join("ordinary.txt")).unwrap(),old);assert_eq!(fs::read(b.join("later.txt")).unwrap(),later);assert_eq!(fs::read(b.join("nested/.cloudsync-work-near/near.txt")).unwrap(),near_bytes);
 // B owns its own work directory; only A's private sentinel must not arrive.
 assert_eq!(worker(&r,"reserved-owner-b"),b_owner);assert!(fs::symlink_metadata(b_work.join("fixture-reserved-root-sentinel.bin")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));assert!(fs::symlink_metadata(b.join("nested/.CLOUDSYNC-WORK")).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
 let again=worker(&r,"sync-a");assert_eq!(again["uploaded"],0);assert_eq!(again["downloaded"],0);assert_eq!(again["local_updates"],0);let again_b=worker(&r,"sync-b");assert_eq!(again_b["uploaded"],0);assert_eq!(again_b["downloaded"],0);assert_eq!(again_b["local_updates"],0);reserved_fixture_assert_no_change(&catalog,&worker(&r,"list-a"));
 assert_eq!(worker(&r,"reserved-owner-a"),a_owner);assert_eq!(worker(&r,"reserved-owner-b"),b_owner);assert_eq!(fs::read(&root_private).unwrap(),sentinel);assert_eq!(managed_local_security::identity(&root_private,false).unwrap(),sentinel_id);
 println!("MANAGED_RESERVED_OWNER_ROOT_SKIP a={} b={} root={}",a_owner["work_id"],b_owner["work_id"],r.display());
}
#[test]
fn managed_sync_unexpected_nested_reserved_work_holds_without_writes_then_recovers(){
 let r=root();worker(&r,"init-a");let a=r.join("workspace-a");let owner=worker(&r,"reserved-owner-a");assert_eq!(owner["owner_verified"],true);
 let old=bytes("existing ordinary generation",256);let old_path=a.join("ordinary.txt");let old_id=reserved_fixture_new_sentinel(&old_path,&old);assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let before=worker(&r,"list-a");let baseline=reserved_fixture_baseline(&a);assert_eq!(baseline["files"].as_array().unwrap().len(),1);assert_eq!(baseline["pending"],serde_json::json!([]));assert_eq!(baseline["outbox"],serde_json::json!([]));
 let root_work=a.join(".cloudsync-work");let root_private=root_work.join("fixture-reserved-negative-root-sentinel.bin");let root_bytes:&[u8]=b"owned real work survives rejected pass";let root_id=reserved_fixture_new_sentinel(&root_private,root_bytes);
 let nested=a.join("nested");fs::create_dir(&nested).unwrap();let unexpected=nested.join(".CLOUDSYNC-WORK");fs::create_dir(&unexpected).unwrap();let unexpected_id=managed_local_security::identity(&unexpected,true).unwrap();let protected=unexpected.join("keep.bin");let sentinel=bytes("unexpected synthetic nested work: retain",83);let protected_id=reserved_fixture_new_sentinel(&protected,&sentinel);
 let near=nested.join(".cloudsync-work-near");fs::create_dir(&near).unwrap();let near_file=near.join("near.txt");let near_bytes=bytes("legitimate near name",64);let near_id=reserved_fixture_new_sentinel(&near_file,&near_bytes);let later_path=a.join("later.txt");let later=bytes("ordinary next",128);let later_id=reserved_fixture_new_sentinel(&later_path,&later);
 let repo_before=own_inventory(&r.join("repo"));let hold=worker(&r,"reserved-nested-hold-a");assert_eq!(hold["held"],true);assert!(hold["reason"].as_str().unwrap().contains("unexpected .cloudsync-work directory; retain and inspect"));
 reserved_fixture_assert_no_change(&before,&worker(&r,"list-a"));assert_eq!(own_inventory(&r.join("repo")),repo_before);assert_eq!(reserved_fixture_baseline(&a),baseline);
 assert_eq!(worker(&r,"reserved-owner-a"),owner);assert_eq!(managed_local_security::identity(&root_work,true).unwrap(),owner["work_id"].as_str().unwrap());assert_eq!(managed_local_security::identity(&unexpected,true).unwrap(),unexpected_id);
 for (p,id,expected) in [(&old_path,&old_id,old.as_slice()),(&root_private,&root_id,root_bytes),(&protected,&protected_id,sentinel.as_slice()),(&near_file,&near_id,near_bytes.as_slice()),(&later_path,&later_id,later.as_slice())]{assert_eq!(fs::read(p).unwrap(),expected);assert_eq!(managed_local_security::identity(p,false).unwrap(),*id);}
 // Neither new valid sibling was uploaded before the guard returned. The
 // test owner explicitly moves only its exact synthetic conflict out of the
 // owned workspace (same volume, no overwrite), preserving the sentinel.
 let retained=r.join("fixture-retained-nested-work");assert!(fs::symlink_metadata(&retained).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
 fs::rename(&unexpected,&retained).unwrap();assert!(fs::symlink_metadata(&unexpected).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));assert_eq!(managed_local_security::identity(&retained,true).unwrap(),unexpected_id);assert_eq!(managed_local_security::identity(&retained.join("keep.bin"),false).unwrap(),protected_id);assert_eq!(fs::read(retained.join("keep.bin")).unwrap(),sentinel);
 let healthy=worker(&r,"sync-a");assert_eq!(healthy["uploaded"],2);assert!(healthy["conflicts"].as_array().unwrap().is_empty());assert!(healthy["deferred"].as_array().unwrap().is_empty());let after=worker(&r,"list-a");let files=after["files"].as_array().unwrap();assert_eq!(files.len(),3);assert!(files.iter().any(|v|v["path"]=="ordinary.txt"&&v["id"]==before["files"][0]["id"]));assert!(files.iter().any(|v|v["path"]=="later.txt"));assert!(files.iter().any(|v|v["path"]=="nested/.cloudsync-work-near/near.txt"));
 for row in files.iter().chain(after["directories"].as_array().unwrap().iter()){assert!(!super::reserved_index(row["path"].as_str().unwrap()));}
 assert_eq!(reserved_fixture_baseline(&a)["files"].as_array().unwrap().len(),3);assert_eq!(worker(&r,"reserved-owner-a"),owner);assert_eq!(fs::read(&root_private).unwrap(),root_bytes);assert_eq!(fs::read(retained.join("keep.bin")).unwrap(),sentinel);assert_eq!(managed_local_security::identity(&retained.join("keep.bin"),false).unwrap(),protected_id);
 println!("MANAGED_UNEXPECTED_NESTED_WORK_HOLD_AND_EXPLICIT_RECOVERY root={}",r.display());
}

#[test]
fn managed_sync_noop_20_small_files_reports_actual_operation_counts(){
 let r=root();worker(&r,"init-a");let a=r.join("workspace-a");
 let mut originals=std::collections::BTreeMap::new();
 for i in 0..20{let relative=format!("group-{:02}/small-{i:03}.txt",i/4);let file=a.join(&relative);fs::create_dir_all(file.parent().unwrap()).unwrap();let value=bytes(&format!("fixture {i}"),3600);write_owned(file,&value).unwrap();originals.insert(relative,value);}
 assert_eq!(originals.values().map(|v|v.len()).sum::<usize>(),72000);
 let first=worker(&r,"sync-a");assert_eq!(first["uploaded"],20);assert!(first["conflicts"].as_array().unwrap().is_empty());assert!(first["deferred"].as_array().unwrap().is_empty());
 let before=worker(&r,"list-a");assert_eq!(before["files"].as_array().unwrap().len(),20);
 let measured=worker(&r,"profiled-sync-a");let report=&measured["report"];let counts=&measured["counts"];
 assert_eq!(report["uploaded"],0);assert_eq!(report["downloaded"],0);assert_eq!(report["local_updates"],0);assert!(report["conflicts"].as_array().unwrap().is_empty());assert!(report["deferred"].as_array().unwrap().is_empty());
 assert_eq!(worker(&r,"list-a"),before);
 for(path,expected)in &originals{assert_eq!(&fs::read(a.join(path)).unwrap(),expected);}
 // Diagnostic counts are real call attempts; do not lock in inefficient magnitudes.
 // Some observations must have taken place, but future safe optimizations may lower all counts.
 assert!(counts["workspace_scan_attempts"].as_u64().unwrap()>0);
 assert!(counts["catalog_read_attempts"].as_u64().unwrap()>0);
 for name in ["local_observations","full_digest_attempts","local_id_attempts","baseline_queries","baseline_save_attempts","directory_save_attempts"]{assert!(counts[name].as_u64().is_some());}
 println!("MANAGED_SYNC_COUNTS={counts}");
}


// These two cases require a separately qualified, fresh private NTFS TEMP.
// Neither the test nor its worker can widen the TEMP ACL or use a real profile.
#[test]
fn managed_sync_held_ack_same_bytes_different_file_id_race(){
 let temp=std::env::temp_dir().canonicalize().unwrap();managed_local_security::private_dir(&temp).unwrap();
 for before in [true,false]{
  let r=fixture_root(true);worker(&r,"init-a");let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");
  fs::create_dir(a.parent().unwrap()).unwrap();let old=bytes("ack race old archive",8195);let new=bytes("ack race new same-content generation",8201);
  write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
  worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);assert_eq!(fs::read(&b).unwrap(),old);
  let old_id=managed_local_security::identity(&b,false).unwrap();let acl=managed_local_security::acl_fingerprint(&b).unwrap();
  // A downloaded file stays private whatever its folder passes on. Files with
  // exactly its permissions must be possible in both folders before arming
  // either fault. Delete only through the still-held fresh handles.
  for parent in [b.parent().unwrap(),r.as_path()]{
   let probe=parent.join("ack-inheritance-probe.tmp");
   let f=managed_local_security::create_private_replacement_locked(&fs::File::open(&b).unwrap(),&probe).unwrap();
   assert_eq!(managed_local_security::acl_fingerprint_handle(&f).unwrap(),acl,"replacement permissions differ from downloaded file");
   managed_local_security::delete_locked(&f).unwrap();drop(f);
   assert_eq!(fs::symlink_metadata(&probe).unwrap_err().kind(),std::io::ErrorKind::NotFound);
  }
  let index=r.join("workspace-b/.cloudsync-managed-state/index.sqlite");
  let inspect=||{
   let db=rusqlite::Connection::open(&index).unwrap();
   let base:(String,i64,Option<String>)=db.query_row("SELECT digest,size,local_id FROM baseline WHERE path='course/file.txt'",[],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).unwrap();
   let rows:Vec<String>=db.prepare("SELECT body FROM pending ORDER BY k").unwrap().query_map([],|x|x.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
   (base,rows)
  };
  let original=inspect();assert_eq!(original.0.2.as_deref(),Some(old_id.as_str()));assert!(original.1.is_empty());
  write_owned(&a,&new).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
  let generation=worker(&r,"list-a")["profile"]["generation"].clone();
  let objects=own_inventory(&r.join("repo/logical"));
  let pending=worker(&r,"unknown-new-published-b");assert_eq!(pending["local_updates"],0);
  let held=inspect();assert_eq!(held.0,original.0);assert_eq!(held.1.len(),1);
  let row:serde_json::Value=serde_json::from_str(&held.1[0]).unwrap();
  assert_eq!(row["path"],"course/file.txt");assert_eq!(row["acl"]["original_id"],old_id);assert_eq!(row["acl"]["fingerprint"],acl);
  let stage_id=row["acl"]["stage_id"].as_str().unwrap();assert_ne!(stage_id,old_id);
  let operation=row["op"].as_str().unwrap();let stage=b.parent().unwrap().join(format!(".cloudsync-managed-stage-{operation}.tmp"));
  let quarantine=b.parent().unwrap().join(format!(".cloudsync-managed-quarantine-{operation}.tmp"));
  assert_eq!(fs::symlink_metadata(&stage).unwrap_err().kind(),std::io::ErrorKind::NotFound);
  assert_eq!(managed_local_security::identity(&b,false).unwrap(),stage_id);
  assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);assert_eq!(fs::read(&b).unwrap(),new);
  assert_eq!(managed_local_security::identity(&quarantine,false).unwrap(),old_id);
  assert_eq!(managed_local_security::acl_fingerprint(&quarantine).unwrap(),acl);assert_eq!(fs::read(&quarantine).unwrap(),old);
  let history=r.join("workspace-b/.cloudsync-managed-state/history");let archives:Vec<_>=fs::read_dir(&history).unwrap().map(|e|e.unwrap().path()).collect();
  assert_eq!(archives.len(),0);let history_before=own_inventory(&history);
  let receipt=worker(&r,if before{"held-ack-race-before-b"}else{"held-ack-race-after-b"});
  assert_eq!(receipt["before"],before);assert_eq!(receipt["expected_id"],stage_id);
  let candidate_id=receipt["candidate_id"].as_str().unwrap();assert_ne!(candidate_id,stage_id);assert_ne!(candidate_id,old_id);
  let retained=r.join("ack-race-retained.bin");let candidate=r.join("ack-race-candidate.bin");
  assert_eq!(inspect(),held,"different-generation acknowledgement altered baseline/pending");
  assert_eq!(own_inventory(&history),history_before);assert_eq!(fs::read(&b).unwrap(),new);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),acl);
  assert_eq!(managed_local_security::identity(&b,false).unwrap(),candidate_id);
  assert_eq!(managed_local_security::identity(&retained,false).unwrap(),stage_id);
  assert_eq!(fs::read(&retained).unwrap(),new);
  assert_eq!(managed_local_security::identity(&quarantine,false).unwrap(),old_id);assert_eq!(fs::read(&quarantine).unwrap(),old);
  assert_eq!(managed_local_security::acl_fingerprint(&quarantine).unwrap(),acl);assert!(!stage.exists()&&!candidate.exists());
  assert_eq!(worker(&r,"list-a")["profile"]["generation"],generation);
  assert_eq!(own_inventory(&r.join("repo/logical")),objects);
  println!("MANAGED_HELD_ACK_RACE_CASE={before} owned_root={}",r.display());
 }
 println!("MANAGED_HELD_ACK_RACE_PASS cases=2 different_generation_rejected=2 shared_rename_permitted=2 no_real_provider=true");
}

#[test]
fn managed_sync_opt_in_preview_cold_read_and_version_fence(){
 let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");
 let file=r.join("workspace-a/Projects/Docs/photo.png");
 fs::create_dir_all(file.parent().unwrap()).unwrap();
 let write=|color:[u8;3]|{let mut png=Vec::new();image::RgbImage::from_pixel(512,256,image::Rgb(color)).write_to(&mut std::io::Cursor::new(&mut png),image::ImageFormat::Png).unwrap();write_owned(&file,&png).unwrap();};
 let read=||{
  let got=worker(&r,"cold-preview-b");
  assert_eq!(got["original"],0);assert!(!r.join("workspace-b/Projects").exists());
  got
 };
 write([17,31,59]);
 let ordinary=worker(&r,"sync-a");
 assert_eq!(ordinary["uploaded"],1);assert!(ordinary.get("previews").is_none());
 assert!(read()["pixel"].is_null());
 let first=worker(&r,"sync-previews-a");
 assert_eq!(first["previews"]["published"],1,"{first}");
 let cold=read();assert_eq!(cold["pixel"],serde_json::json!([17,31,59]));
 assert!(cold["ranges"].as_u64().unwrap()>0);
 let stamps:Vec<_>=fs::read_dir(r.join("repo")).unwrap().map(|e|e.unwrap().path())
  .filter(|p|p.file_name().unwrap().to_string_lossy().starts_with("preview-stamp-")).collect();
 assert_eq!(stamps.len(),1);
 let sealed=fs::read(&stamps[0]).unwrap();let mut damaged=sealed.clone();
 let last=damaged.len()-1;damaged[last]^=1;
 write_owned(&stamps[0],damaged).unwrap();assert!(read()["pixel"].is_null());
 write_owned(&stamps[0],sealed).unwrap();
 let warm=worker(&r,"sync-previews-a");
 assert_eq!(warm["previews"]["hits"],1);assert_eq!(warm["previews"]["published"],0);
 write([83,55,91]);assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 assert!(read()["pixel"].is_null());
 assert_eq!(worker(&r,"sync-previews-a")["previews"]["published"],1);
 assert_eq!(read()["pixel"],serde_json::json!([83,55,91]));
}

#[test]
fn managed_sync_resident_worker_requires_live_item_owner_in_process(){
 let r=fixture_root(true);worker(&r,"init-a");
 let docs=r.join("workspace-a/Projects/Docs");fs::create_dir_all(&docs).unwrap();
 for ext in ["pdf","mp4"]{
  write_owned(docs.join(format!("file.{ext}")),bytes("owner denial only",1024)).unwrap();
 }
 let check=|mode|{
  let report=worker(&r,mode);
  assert_eq!(report["previews"]["published"],0);
  assert_eq!(report["previews"]["deferred"],2);
  assert_eq!(report["previews"]["scan_complete"],true);
  for name in ["pack-generations","packs"]{assert_eq!(fs::read_dir(r.join("repo").join(name)).unwrap().count(),0);}
  assert!(fs::read_dir(r.join("repo")).unwrap().all(|e|!e.unwrap().file_name().to_string_lossy().starts_with("preview-stamp-")));
  report
 };
 assert_eq!(check("sync-previews-a")["uploaded"],2);
 #[cfg(feature="resident-preview-worker")]
 assert_eq!(check("deny-native-previews-a")["uploaded"],0);
}

#[test]
fn managed_sync_root_and_shallow_png_publish_and_cold_read(){
 use base64::Engine;let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
 let png=|rgb:[u8;3]|{let mut raw=Vec::new();image::RgbImage::from_pixel(16,8,image::Rgb(rgb)).write_to(&mut std::io::Cursor::new(&mut raw),image::ImageFormat::Png).unwrap();raw};
 let top=png([19,53,97]);let leaf=png([101,47,13]);fs::create_dir(wa.join("Photos")).unwrap();write_owned(wa.join("top.png"),&top).unwrap();write_owned(wa.join("Photos/leaf.png"),&leaf).unwrap();
 let report=worker(&r,"sync-previews-a");assert_eq!(report["uploaded"],2);assert_eq!(report["previews"]["published"],2,"{report}");assert_eq!(report["previews"]["deferred"],0);worker(&r,"attach-b");
 let before=own_inventory(&r.join("repo"));let receiver=own_inventory(&wb);let result=worker(&r,"root-shallow-preview-cold-b");assert_eq!(result["original"],0);assert!(result["ranges"].as_u64().unwrap()>0);assert_eq!(result["summary"]["entries"].as_array().unwrap().len(),2);let entries=result["summary"]["entries"].as_array().unwrap();assert!(entries.iter().any(|e|e["live_path"]=="top.png")&&entries.iter().any(|e|e["live_path"]=="Photos/leaf.png"));
 for (name,raw,pixel) in [("top",&top,[19,53,97]),("leaf",&leaf,[101,47,13])]{let wire=&result[name];assert_eq!(wire["source"],"cloud");assert_eq!(wire["version"]["hash"],blake3::hash(raw).to_hex().as_str());let decoded=base64::engine::general_purpose::STANDARD.decode(wire["image_base64"].as_str().unwrap()).unwrap();assert_eq!(image::load_from_memory(&decoded).unwrap().to_rgb8().get_pixel(0,0).0,pixel)}
 assert_eq!(own_inventory(&r.join("repo")),before);assert_eq!(own_inventory(&wb),receiver);assert!(!wb.join("top.png").exists()&&!wb.join("Photos").exists());
}

#[test]
fn managed_scoped_preview_fixture_excluded_media_never_enters_publication(){
 use base64::Engine;
 let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");let wb=r.join("workspace-b");
 for folder in ["Included","Excluded"]{fs::create_dir(wa.join(folder)).unwrap();}
 let png=|rgb:[u8;3]|{let mut raw=Vec::new();image::RgbImage::from_pixel(16,8,image::Rgb(rgb)).write_to(&mut std::io::Cursor::new(&mut raw),image::ImageFormat::Png).unwrap();raw};
 let admitted=png([19,53,97]);let excluded=png([101,47,13]);
 write_owned(wa.join("Included/photo.png"),&admitted).unwrap();write_owned(wa.join("Excluded/photo.png"),&excluded).unwrap();
 write_owned(wa.join("Excluded/native.pdf"),b"synthetic excluded native file; no render").unwrap();
 assert_eq!(worker(&r,"sync-a")["uploaded"],3);worker(&r,"attach-b");
 let logical=worker(&r,"list-a");let index=wa.join(".cloudsync-managed-state");let marker=fs::read(index.join("index-marker.json")).unwrap();
 let pass=worker(&r,"scoped-previews-a");
 assert_eq!(pass["preview_calls"],serde_json::json!(["Included/photo.png"]));
 assert_eq!(pass["fixture_active_revision"],1);assert_eq!(pass["fixture_same_sync_lock"],true);
 assert!(r.join("state-a/.cloudsync-managed-active-selection-v1-00000000000000000001").is_file());
 assert_eq!(pass["report"]["previews"]["published"],1);assert_eq!(pass["report"]["previews"]["deferred"],0);
 assert_eq!(pass["report"]["previews"]["scan_complete"],true);
 let stamps=fs::read_dir(r.join("repo")).unwrap().filter(|e|e.as_ref().unwrap().file_name().to_string_lossy().starts_with("preview-stamp-")).count();
 assert_eq!(stamps,1);
 let repo_after=own_inventory(&r.join("repo"));let receiver_state=own_inventory(&r.join("state-b"));let receiver_workspace=own_inventory(&wb);
 let cold=worker(&r,"scoped-preview-cold-b");
 assert_eq!(cold["original"],0);assert!(cold["ranges"].as_u64().unwrap()>0);assert_eq!(cold["excluded"],true);
 let entries=cold["summary"]["entries"].as_array().unwrap();assert_eq!(entries.len(),1);assert_eq!(entries[0]["live_path"],"Included/photo.png");
 let wire=&cold["admitted"];assert_eq!(wire["source"],"cloud");assert_eq!(wire["version"]["hash"],blake3::hash(&admitted).to_hex().as_str());
 let decoded=base64::engine::general_purpose::STANDARD.decode(wire["image_base64"].as_str().unwrap()).unwrap();
 assert_eq!(image::load_from_memory(&decoded).unwrap().to_rgb8().get_pixel(0,0).0,[19,53,97]);
 assert_eq!(worker(&r,"list-a"),logical);assert_eq!(own_inventory(&r.join("repo")),repo_after);
 assert_eq!(own_inventory(&r.join("state-b")),receiver_state);assert_eq!(own_inventory(&wb),receiver_workspace);
 assert_eq!(fs::read(wa.join("Included/photo.png")).unwrap(),admitted);assert_eq!(fs::read(wa.join("Excluded/photo.png")).unwrap(),excluded);
 assert_eq!(fs::read(index.join("index-marker.json")).unwrap(),marker);
 assert!(!wb.join("Included").exists()&&!wb.join("Excluded").exists());
 println!("MANAGED_SCOPED_PREVIEW_FIXTURE root={}",r.display());
}

#[test]
fn managed_scoped_preview_admitted_png_diagnostic_same_lock(){
 let r=fixture_root(true);worker(&r,"init-a");let wa=r.join("workspace-a");
 fs::create_dir(wa.join("Included")).unwrap();let mut raw=Vec::new();
 image::RgbImage::from_pixel(16,8,image::Rgb([19,53,97])).write_to(&mut std::io::Cursor::new(&mut raw),image::ImageFormat::Png).unwrap();
 write_owned(wa.join("Included/photo.png"),&raw).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
 let pass=worker(&r,"scoped-previews-a");assert_eq!(pass["preview_calls"],serde_json::json!(["Included/photo.png"]));
 assert_eq!(pass["fixture_active_revision"],1);assert_eq!(pass["fixture_same_sync_lock"],true);
 // Fixed phase/category names and bounded OS codes, never raw error text or keys.
 println!("MANAGED_SCOPED_PREVIEW_DIAGNOSTIC={}",pass["preview_failure_diagnostics"]);
 assert_eq!(pass["report"]["previews"]["published"],1,"preview counts={}",pass["report"]["previews"]);
 assert_eq!(pass["report"]["previews"]["deferred"],0);assert_eq!(pass["preview_failure_diagnostics"],serde_json::json!([]));
}

#[test]
fn managed_sync_cold_preview_wire_result_and_readiness(){
 use base64::Engine;
 let r=fixture_root(true);worker(&r,"init-a");worker(&r,"attach-b");
 let path=r.join("workspace-a/Projects/Docs/photo.png");fs::create_dir_all(path.parent().unwrap()).unwrap();
 let mut png=Vec::new();image::RgbImage::from_pixel(512,256,image::Rgb([17,83,29])).write_to(&mut std::io::Cursor::new(&mut png),image::ImageFormat::Png).unwrap();
 write_owned(&path,&png).unwrap();
 let pass=worker(&r,"sync-previews-a");assert_eq!(pass["previews"]["published"],1,"{pass}");
 let received=worker(&r,"cold-preview-wire-b");assert_eq!(received["original"],0);assert!(received["ranges"].as_u64().unwrap()>0);assert!(!r.join("workspace-b/Projects").exists());
 let caps=&received["capabilities"];assert_eq!(caps["schema"],1);assert_eq!(caps["read_only"],true);
 assert_eq!(caps["native_worker_compiled"],cfg!(feature="resident-preview-worker"));assert_eq!(caps["native_worker_ready"],false);assert_eq!(caps["native_worker_status"],"authenticated_host_required");
 let wire=&received["receipt"];assert_eq!(wire["schema"],1);assert_eq!(wire["source"],"cloud");assert_eq!(wire["width"],256);assert_eq!(wire["height"],128);
 assert_eq!(wire["version"]["size"],png.len() as u64);assert_eq!(wire["version"]["hash"],blake3::hash(&png).to_hex().as_str());
 let data=base64::engine::general_purpose::STANDARD.decode(wire["image_base64"].as_str().unwrap()).unwrap();
 assert!(data.len()<=cloudsync_formats::desktop_preview::MAX_PREVIEW_BYTES);assert_eq!(image::load_from_memory(&data).unwrap().to_rgb8().get_pixel(0,0).0,[17,83,29]);
}

#[test]fn managed_sync_native_deployment_inspection_does_not_publish(){
 let r=root();worker(&r,"init-a");
 let before=worker(&r,"list-a");
 let objects=own_inventory(&r.join("repo/logical"));
 let status=worker(&r,"native-deployment-status-a");
 assert_eq!(status["schema"],1);assert_eq!(status["native_worker_ready"],false);
 assert_eq!(status["image_previews_available"],true);assert_eq!(status["independent_owner_policy_required"],true);
 #[cfg(not(feature="resident-preview-worker"))]
 assert_eq!(status["native_worker_status"],"native_worker_not_compiled");
 #[cfg(feature="resident-preview-worker")]
 assert!(matches!(status["native_worker_status"].as_str(),Some("portable_install"|"worker_verification_unavailable")));
 #[cfg(feature="resident-preview-worker")]
 {
  let denied=worker(&r,"native-activation-mismatched-repository-a");
  assert_eq!(denied["denied"],true);assert_eq!(denied["installation_absent"],true);
 }
 assert_eq!(worker(&r,"list-a"),before);assert_eq!(own_inventory(&r.join("repo/logical")),objects);
}

#[test]fn managed_sync_explicit_gated_preview_session_revokes_all_preview_routes(){
 let r=root();worker(&r,"init-a");let before=worker(&r,"list-a");
 let objects=own_inventory(&r.join("repo/logical"));
 let outcome=worker(&r,"gated-preview-session-revocation-a");
 assert_eq!(outcome,serde_json::json!({"all_preview_routes_denied":true,"ordinary_list_unchanged":true,
  "already_revoked_denied":true}));
 let fresh=worker(&r,"fresh-ungated-preview-session-a");
 assert_eq!(fresh["capabilities"]["native_worker_status"],"authenticated_host_required");
 assert_eq!(fresh["list"],before);
 assert_eq!(own_inventory(&r.join("repo/logical")),objects);
}

 #[test]
 fn managed_history_move_real_phase_matrix_no_copy(){
  for(mode,phase)in [("history-before-old-b","Planned"),("unknown-old-moved-b","Planned"),("unknown-new-published-b","PublishDispatched"),("history-after-acl-b","NewVerified"),("history-after-archive-b","NewVerified")]{
   let r=fixture_root(true);worker(&r,"init-a");
   let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();
   let old=bytes("history physical old",8195);let new=bytes("history physical new",8201);write_owned(&a,&old).unwrap();
   assert_eq!(worker(&r,"sync-a")["uploaded"],1);worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);
   let old_id=managed_local_security::identity(&b,false).unwrap();
   let old_native=managed_local_security::full_file_identity_handle(&std::fs::File::open(&b).unwrap()).unwrap();
   let old_acl=managed_local_security::acl_fingerprint(&b).unwrap();
   let index=r.join("workspace-b/.cloudsync-managed-state/index.sqlite");
   let inspect=||{let db=rusqlite::Connection::open(&index).unwrap();let baseline:String=db.query_row("SELECT digest FROM baseline WHERE path='course/file.txt'",[],|x|x.get(0)).unwrap();let rows:Vec<String>=db.prepare("SELECT body FROM pending").unwrap().query_map([],|x|x.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();(baseline,rows)};
   let baseline=inspect().0;write_owned(&a,&new).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
   let report=worker(&r,mode);assert_eq!(report["local_updates"],0);
   let(baseline_after,rows)=inspect();assert_eq!(baseline_after,baseline);assert_eq!(rows.len(),1);
   let row:serde_json::Value=serde_json::from_str(&rows[0]).unwrap();let plan=&row["acl"]["history_move"];
   assert_eq!(plan["phase"],phase);assert_eq!(plan["old_full_id"],old_native);
   let new_id=row["acl"]["stage_id"].as_str().unwrap();assert_ne!(old_id,new_id);
   let op=row["op"].as_str().unwrap();let stage=b.parent().unwrap().join(format!(".cloudsync-managed-stage-{op}.tmp"));let q=b.parent().unwrap().join(format!(".cloudsync-managed-quarantine-{op}.tmp"));
   let history=r.join("workspace-b/.cloudsync-managed-state/history");let archive=history.join(format!("{op}.bin"));
   let old_location=if mode=="history-before-old-b"{&b}else if mode=="history-after-archive-b"{&archive}else{&q};
   assert_eq!(managed_local_security::identity(old_location,false).unwrap(),old_id);
   assert_eq!(managed_local_security::full_file_identity_handle(&std::fs::File::open(old_location).unwrap()).unwrap(),old_native);
   assert_eq!(fs::read(old_location).unwrap(),old);
   let expected_old_acl=if mode=="history-after-acl-b"||mode=="history-after-archive-b"{plan["acl"]["archive_acl"].as_str().unwrap()}else{old_acl.as_str()};
   assert_eq!(managed_local_security::acl_fingerprint(old_location).unwrap(),expected_old_acl);
   let new_location=if phase=="Planned"{&stage}else{&b};assert_eq!(managed_local_security::identity(new_location,false).unwrap(),new_id);assert_eq!(fs::read(new_location).unwrap(),new);
   assert_eq!(fs::read_dir(&history).unwrap().count(),if mode=="history-after-archive-b"{1}else{0});
   assert_eq!(worker(&r,"recover-b-only")["recovered"],true);
   assert!(inspect().1.is_empty());assert!(!stage.exists()&&!q.exists());
   if phase=="Planned"{
    assert_eq!(inspect().0,baseline);assert_eq!(fs::read(&b).unwrap(),old);assert_eq!(managed_local_security::identity(&b,false).unwrap(),old_id);assert_eq!(managed_local_security::acl_fingerprint(&b).unwrap(),old_acl);assert_eq!(fs::read_dir(&history).unwrap().count(),0);
   }else{
    assert_eq!(inspect().0,blake3::hash(&new).to_hex().to_string());assert_eq!(fs::read(&b).unwrap(),new);assert_eq!(managed_local_security::identity(&b,false).unwrap(),new_id);
    assert_eq!(fs::read(&archive).unwrap(),old);assert_eq!(managed_local_security::identity(&archive,false).unwrap(),old_id);
    assert_eq!(managed_local_security::full_file_identity_handle(&std::fs::File::open(&archive).unwrap()).unwrap(),old_native);
    let lock=managed_local_security::private_archive_locked(&archive).unwrap();assert!(managed_local_security::acl_is_protected(&lock).unwrap());drop(lock);
    assert_eq!(fs::read_dir(&history).unwrap().count(),1);
   }
   println!("MANAGED_HISTORY_MOVE_PHASE {mode} old={old_native} root={}",r.display());
  }
 }

 #[test]
 fn managed_history_late_compatible_writer_defers_and_preserves_verified_candidate(){
  let r=fixture_root(true);worker(&r,"init-a");
  let a=r.join("workspace-a/course/file.txt");let b=r.join("workspace-b/course/file.txt");fs::create_dir(a.parent().unwrap()).unwrap();
  let old=bytes("history late writer old",8195);let new=bytes("history late writer new",8201);
  write_owned(&a,&old).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
  worker(&r,"attach-b");assert_eq!(worker(&r,"sync-b")["downloaded"],1);
  let old_id=managed_local_security::identity(&b,false).unwrap();
  write_owned(&a,&new).unwrap();assert_eq!(worker(&r,"sync-a")["uploaded"],1);
  let report=worker(&r,"history-late-writer-b");assert_eq!(report["late_writer_holds"],true);
  assert_eq!(report["busy_recovery_preserved_stage"],true);assert_eq!(report["released_writer_rollback"],true);
  assert_eq!(fs::read(&b).unwrap(),old);assert_eq!(managed_local_security::identity(&b,false).unwrap(),old_id);
  assert_eq!(worker(&r,"sync-b")["local_updates"],1);assert_eq!(fs::read(&b).unwrap(),new);
  let history=r.join("workspace-b/.cloudsync-managed-state/history");
  let archived:Vec<_>=fs::read_dir(&history).unwrap().map(|e|e.unwrap().path()).collect();
  assert_eq!(archived.len(),1);assert_eq!(managed_local_security::identity(&archived[0],false).unwrap(),old_id);
  assert_eq!(fs::read(&archived[0]).unwrap(),old);
  println!("MANAGED_HISTORY_LATE_WRITER_HOLD_REAL root={}",r.display());
 }
