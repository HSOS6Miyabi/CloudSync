 //! Explicit owner-only synthetic Local capability probe. Never call during Observe,
 //! ordinary scan, or implicit activation. Caller must hold the current actual
 //! workspace/remote writer lease and consume the explicit owner confirmation.
 //! The existing authority Connection is borrowed, not opened or created here.
 use super::*;
 use rusqlite::{params,Connection,TransactionBehavior};
 use cloudsync_base::remote_history::{HistoryMoveObservation,PermanentDeleteObservation,HistoryGroupObservation,QualifiedHistoryGroup};

 #[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
 pub enum ProbePurpose{HistoryMoveAndArchive,ManagedRecycle}
 #[derive(Debug,Serialize,Deserialize)]
 #[serde(deny_unknown_fields)]
 struct ProbeReceipt{
  root_id:String,parent_id:String,directory_id:String,source_id:String,
  old_generation:String,archived_generation:String,restored_generation:String,
  collision_preserved:bool,stale_move_refused:bool,occupied_move_refused:bool,
  exact_archive:bool,exact_listing:bool,restore_collision_refused:bool,
  exact_restore:bool,stale_purge_refused:bool,exact_purge:bool,exact_cleanup:bool,
 }
 pub struct DurableProbeOutcome{
  scope:[u8;32],purpose:ProbePurpose,proof:[u8;32],
  history:QualifiedHistoryMove,permanent:QualifiedPermanentDelete,group:QualifiedHistoryGroup,reactivation:cloudsync_base::remote_history::QualifiedHistoryReactivation,
 }
 impl DurableProbeOutcome{
  pub fn proof(&self)->[u8;32]{self.proof}
  pub fn history(&self)->Result<(&QualifiedHistoryMove,&QualifiedPermanentDelete)>{
   ensure!(self.purpose==ProbePurpose::HistoryMoveAndArchive,"different confirmed probe purpose");
   Ok((&self.history,&self.permanent))
  }
  pub fn managed_recycle(&self)->Result<(cloudsync_base::remote_recycle::ScopedOwnedRecycleCapabilities,&QualifiedHistoryGroup)>{
   use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence};
   ensure!(self.purpose==ProbePurpose::ManagedRecycle,"different confirmed probe purpose");
   Ok((ScopedOwnedRecycleCapabilities{scope:self.scope,operations:RecycleOperations{
    send:RecycleOpEvidence::Qualified,list:RecycleOpEvidence::Qualified,preview:RecycleOpEvidence::Unknown,
    restore:RecycleOpEvidence::Qualified,permanent_delete:RecycleOpEvidence::Qualified,purge:RecycleOpEvidence::Qualified}},&self.group))
  }
 }

 // Existing parent leases remain held. A new short DELETE handle excludes
 // rename of this exact child. Directory emptiness is checked under that
 // handle; native disposition itself must also reject a non-empty directory.
 // If final absence cannot be proven, retain journal evidence and HOLD.
 fn delete_exact_empty_directory(root:&Path,relative:&str,parent_id:&str,dir_id:&str)->Result<()>{
  use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES};
  let(path,parents)=direct_local_path_lease(root,relative)?.context("probe cleanup parent absent")?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("probe parent")?)?==parent_id,
   "probe cleanup parent changed");
  let directory=OpenOptions::new().access_mode(DELETE|FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
   .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&directory)?==dir_id,"probe cleanup directory changed");
  security::locked_path_matches(&directory,&path)?;
  ensure!(fs::read_dir(&path)?.next().transpose()?.is_none(),"probe cleanup directory not empty");
  security::locked_path_matches(&directory,&path)?;
  security::delete_locked(&directory)?;drop(directory);
  ensure!(absent(&path)?,"probe directory deletion not confirmed");Ok(())
 }

 fn new_probe_file(root:&Path,key:&str,parent_id:&str,bytes:&[u8])->Result<HistoryObjectReceipt>{
  let(path,parents)=direct_local_path_lease(root,key)?.context("probe file parent absent")?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("probe file parent")?)?==parent_id&&absent(&path)?,"probe create parent changed or occupied");
  let mut f=security::open_move_locked(&path,true)?;
  let id=direct_local_file_id(&f)?;f.write_all(bytes)?;f.sync_all()?;drop(f);
  let f=open_observe(&path)?;let got=receipt(&f,key)?;
  ensure!(got.object_id==id&&got.stored_bytes==Some(bytes.len() as u64),"probe file changed");Ok(got)
 }
 fn exact_bytes(root:&Path,key:&str,expected:&HistoryObjectReceipt,bytes:&[u8])->Result<bool>{
  let(path,_parents)=direct_local_path_lease(root,key)?.context("probe read parent absent")?;
  let mut f=open_observe(&path)?;let before=receipt(&f,key)?;
  let mut data=Vec::new();(&mut f).take(bytes.len() as u64+1).read_to_end(&mut data)?;
  Ok(before==*expected&&data==bytes&&receipt(&f,key)?==before)
 }

 /// Native operations below are deliberately inaccessible to ordinary callers;
 /// host confirms and binds actual authority before invoking this adapter.
 /// `confirmation` is the one-use owner command proof, not a policy flag.
 /// A failed/unknown run is retained armed; there is no automatic re-arm.
 pub fn measure_explicit_owned_scope(
  conn:&mut Connection,store:&Store,scope:[u8;32],owner:[u8;32],root_id:&str,
  control_parent:&str,control_parent_id:&str,purpose:ProbePurpose,confirmation:[u8;32],readiness_binding:[u8;32],policy_subject:[u8;32],
 )->Result<DurableProbeOutcome>{
  ensure!(scope!=[0;32]&&owner!=[0;32]&&confirmation!=[0;32]&&readiness_binding!=[0;32]&&policy_subject!=[0;32]&&!root_id.is_empty()&&!control_parent_id.is_empty(),"explicit probe owner binding absent");
  let root=root_for(store)?;
  let root_lease=cloudsync_base::model::ordinary_directory_lease(&root)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&root_lease)?==root_id,"probe remote root changed");
  ensure!(cloudsync_base::model::valid_path(control_parent),"probe control parent malformed");
  let op=uuid::Uuid::new_v4().simple().to_string();
  let rel=format!("{control_parent}/capability-probe-{op}");
  let(path,parents)=direct_local_path_lease(&root,&rel)?.context("probe owned control parent absent")?;
  let parent=parents.last().context("probe actual control parent")?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parent)?==control_parent_id&&absent(&path)?,"probe control parent changed or occupied");
  crate::remote_history_journal::require_probe_ledger_settled(conn,scope,owner)?;
  cloudsync_workspace_state::ensure_schema(conn,"remote_owned_capability_probe",1,|tx|{
   tx.execute_batch(crate::remote_history_journal::PROBE_SCHEMA_SQL)?;Ok(())
  })?;
  let scope_hex=::hex::encode(scope);let owner_hex=::hex::encode(owner);
  let plan=serde_json::to_vec(&(root_id,control_parent,control_parent_id,&rel,purpose,readiness_binding,policy_subject))?;
  let confirmation_hex=::hex::encode(confirmation);
  {let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
   crate::remote_history_journal::require_probe_ledger_settled(&tx,scope,owner)?;
   tx.execute("INSERT INTO remote_owned_capability_probe(scope,owner,confirmation,op,plan,phase) VALUES(?1,?2,?3,?4,?5,1)",params![scope_hex,owner_hex,confirmation_hex,op,plan])?;
   tx.commit()?;}
  let created=create_directory(parent,path.file_name().context("probe leaf")?)?;
  let dir_id=cloudsync_base::model::ordinary_directory_full_identity_handle(&created)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity(&path)?==dir_id,"probe directory creation readback differs");
  ensure!(conn.execute("UPDATE remote_owned_capability_probe SET dir_id=?4 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=1 AND dir_id IS NULL",params![scope_hex,owner_hex,op,dir_id])?==1,"probe directory binding CAS");
  let live=format!("{rel}/live");let archive=format!("{rel}/archive");let collision=format!("{rel}/collision");
  let payload=b"CloudSync synthetic capability probe v1";let occupied=b"independent synthetic collision";
  let old=new_probe_file(&root,&live,&dir_id,payload)?;
  let other=new_probe_file(&root,&collision,&dir_id,occupied)?;
  let move_leaf=|a:&str,b:&str,x:&HistoryObjectReceipt,v:&str|move_exact_leaf(&root,a,b,Some(&dir_id),&dir_id,&x.object_id,v,x.stored_bytes);
  let occupied_move_refused=move_leaf(&live,&collision,&old,&old.object_version).is_err();
  let stale_move_refused=move_leaf(&live,&archive,&old,"stale").is_err();
  let collision_preserved=exact_bytes(&root,&live,&old,payload)?&&exact_bytes(&root,&collision,&other,occupied)?;
  ensure!(occupied_move_refused&&stale_move_refused&&collision_preserved,"probe move negative evidence absent");
  let(_,archived)=move_leaf(&live,&archive,&old,&old.object_version)?;
  let exact_archive=archived.object_id==old.object_id&&absent(&root.join(&live))?&&exact_bytes(&root,&archive,&archived,payload)?;
  let mut names=fs::read_dir(&path)?.map(|e|e.map(|v|v.file_name())).collect::<std::io::Result<Vec<_>>>()?;names.sort();
  let exact_listing=names==[std::ffi::OsString::from("archive"),std::ffi::OsString::from("collision")];
  ensure!(exact_archive&&exact_listing,"probe archive/list evidence absent");
  let restore_collision_refused=move_leaf(&archive,&collision,&archived,&archived.object_version).is_err()
   &&exact_bytes(&root,&collision,&other,occupied)?&&exact_bytes(&root,&archive,&archived,payload)?;
  let(_,restored)=move_leaf(&archive,&live,&archived,&archived.object_version)?;
  let exact_restore=restored.object_id==old.object_id&&absent(&root.join(&archive))?&&exact_bytes(&root,&live,&restored,payload)?;
  let stale_purge_refused=delete_exact_leaf(&root,&live,&dir_id,&restored.object_id,"stale",restored.stored_bytes).is_err()&&exact_bytes(&root,&live,&restored,payload)?;
  ensure!(restore_collision_refused&&exact_restore&&stale_purge_refused,"probe restore/purge negative evidence absent");
  let exact_purge=delete_exact_leaf(&root,&live,&dir_id,&restored.object_id,&restored.object_version,restored.stored_bytes)?==restored;
  ensure!(exact_purge&&delete_exact_leaf(&root,&collision,&dir_id,&other.object_id,&other.object_version,other.stored_bytes)?==other,"probe exact disposition differs");
  drop(created);delete_exact_empty_directory(&root,&rel,control_parent_id,&dir_id)?;
  let exact_cleanup=absent(&path)?;
  let outcome=ProbeReceipt{root_id:root_id.into(),parent_id:control_parent_id.into(),directory_id:dir_id.clone(),source_id:old.object_id,
   old_generation:old.object_version,archived_generation:archived.object_version,restored_generation:restored.object_version,
   collision_preserved,stale_move_refused,occupied_move_refused,exact_archive,exact_listing,restore_collision_refused,exact_restore,stale_purge_refused,exact_purge,exact_cleanup};
  let qualified=outcome.qualify(scope,purpose,[0;32])?;
  let result=serde_json::to_vec(&outcome)?;
  let proof=*blake3::hash(&serde_json::to_vec(&("CS/owned-capability-probe/v1",scope,owner,confirmation,&op,&plan,&result))?).as_bytes();
  {let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
   ensure!(tx.execute("UPDATE remote_owned_capability_probe SET phase=2,result=?6,result_b3=?7 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=1 AND dir_id=?4 AND plan=?5",params![scope_hex,owner_hex,op,dir_id,plan,result,::hex::encode(proof)])?==1,"probe completion CAS refused");tx.commit()?;}
  Ok(DurableProbeOutcome{proof,..qualified})
 }
 #[cfg(test)]
 #[test]
 fn owned_synthetic_probe_receipt_is_durable_one_use_and_never_adopts()->Result<()>{
  let d=tempfile::tempdir()?;let root=d.path().join("remote");fs::create_dir(&root)?;
  let root=root.canonicalize()?;fs::create_dir(root.join("control"))?;
  fs::write(root.join("control/foreign"),b"untouched")?;
  let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
  let parent_id=cloudsync_base::model::ordinary_directory_full_identity(&root.join("control"))?;
  let store=Store::Local(root.clone());let state=d.path().join("state");fs::create_dir(&state)?;let mut conn=cloudsync_workspace_state::open(&state)?;
  // A distinct existing directory with content cannot be removed even if its
  // physical ID is positively known; a wrong ID is also a negative gate.
  fs::create_dir(root.join("control/foreign-dir"))?;
  fs::write(root.join("control/foreign-dir/leaf"),b"foreign")?;
  let foreign=cloudsync_base::model::ordinary_directory_full_identity(&root.join("control/foreign-dir"))?;
  assert!(delete_exact_empty_directory(&root,"control/foreign-dir",&parent_id,"wrong").is_err());
  assert!(delete_exact_empty_directory(&root,"control/foreign-dir",&parent_id,&foreign).is_err());
  let outcome=measure_explicit_owned_scope(&mut conn,&store,[1;32],[2;32],&root_id,"control",&parent_id,ProbePurpose::ManagedRecycle,[3;32],[4;32],[5;32])?;
  assert!(outcome.history().is_err());assert!(outcome.managed_recycle()?.0.fully_qualified([1;32]));
  assert_ne!(outcome.proof(),[0;32]);drop(conn);
  let mut conn=cloudsync_workspace_state::open_existing(&state)?;
  let phase:i64=conn.query_row("SELECT phase FROM remote_owned_capability_probe",[],|r|r.get(0))?;assert_eq!(phase,2);
  crate::remote_history_journal::require_probe_ledger_settled(&conn,[1;32],[2;32])?;
  assert!(crate::remote_history_journal::require_probe_ledger_settled(&conn,[5;32],[2;32]).is_err());
  assert!(crate::remote_history_journal::require_probe_ledger_settled(&conn,[1;32],[5;32]).is_err());
  let tx=conn.transaction()?;
  tx.execute("UPDATE remote_owned_capability_probe SET owner=?1",[&[2u8;32][..]])?;
  assert!(crate::remote_history_journal::require_probe_ledger_settled(&tx,[1;32],[2;32]).is_err());tx.rollback()?;
  let tx=conn.transaction()?;
  tx.execute("UPDATE remote_owned_capability_probe SET result_b3=?1",[::hex::encode([9u8;32])])?;
  assert!(crate::remote_history_journal::require_probe_ledger_settled(&tx,[1;32],[2;32]).is_err());tx.rollback()?;

  assert!(measure_explicit_owned_scope(&mut conn,&store,[1;32],[2;32],&root_id,"control",&parent_id,ProbePurpose::ManagedRecycle,[3;32],[4;32],[5;32]).is_err());
  assert_eq!(fs::read(root.join("control/foreign"))?,b"untouched");
  assert_eq!(fs::read(root.join("control/foreign-dir/leaf"))?,b"foreign");
  assert_eq!(fs::read_dir(root.join("control"))?.count(),2);Ok(())
 }
 /// Exact durable positive observation. Caller supplies the current held
 /// owner-readiness binding and a separate explicit enable confirmation.
 /// This only initializes a formerly absent root; no policy change, ordinary
 /// group dispatch or raw fallback is authorized by this result.
 pub(crate) fn enroll_confirmed_owned_root(
  conn:Connection,store:&Store,ready:&DirectLocalProbeReadiness,purpose:ProbePurpose,
  probe_proof:[u8;32],enable_confirmation:[u8;32],policy_subject:[u8;32],
 )->Result<crate::remote_history_journal::RootEnrollmentOutcome>{
  use crate::remote_history_journal::{OwnedRootKind,EnrolledManagementRoot};
  let scope=ready.scope();let owner=ready.owner();
  ensure!(probe_proof!=[0;32]&&enable_confirmation!=[0;32],"explicit root enrollment proof absent");
  let(root,parents)=direct_local_path_lease(&root_for(store)?,&format!("{}/owner.json",ready.control_parent()))?.context("confirmed probe parent absent")?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("probe control parent")?)?==ready.control_parent_id(),"probe control parent changed");
  // Retained ready marker is already verified; the same root/control parent
  // is rechecked before consuming the actual previously measured receipt.
  let _=root;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity(&root_for(store)?)?==ready.root_id(),"remote root changed");
  let qualified=qualified_enrollment_probe(&conn,ready,purpose,probe_proof,policy_subject)?;
  let mut journal=HistoryJournal::open(conn,scope,owner)?;
  let kind=match purpose{ProbePurpose::HistoryMoveAndArchive=>OwnedRootKind::History,ProbePurpose::ManagedRecycle=>OwnedRootKind::Trash};
  // Both observations occur before arm and strictly require physical absence;
  // if a root exists even with the same name, it cannot be adopted here.
  let trash_absence=match purpose{
   ProbePurpose::HistoryMoveAndArchive=>{ensure!(ready.roots.history.is_none(),"history root already exists");let id=observe_fresh_root(store)?.context("fresh history root not absent")?;ensure!(id==ready.root_id(),"history root scope changed");None},
   ProbePurpose::ManagedRecycle=>{ensure!(ready.roots.trash.is_none(),"trash root already exists");let(id,absence)=observe_fresh_trash_root(store)?.context("fresh trash root not absent")?;ensure!(id==ready.root_id(),"trash root scope changed");Some(absence)},
  };
  let activation=journal.arm_owned_root_enrollment(kind,ready.root_id(),ready.binding_proof(),probe_proof,enable_confirmation)?;
  let nonce=activation.marker_nonce();
  let enrolled=match purpose{
   ProbePurpose::HistoryMoveAndArchive=>{let(h,p)=qualified.history()?;h.require_scope(scope)?;p.require_scope(scope)?;
    journal.reserve_root(ready.root_id(),nonce)?;let ticket=journal.arm_root_create(ready.root_id(),nonce)?;
    let actual=create_fresh_root(store,&ticket)?;journal.verify_created_root(ticket,&actual)?;EnrolledManagementRoot::History(actual)},
   ProbePurpose::ManagedRecycle=>{let(cap,group)=qualified.managed_recycle()?;group.require(scope,cloudsync_base::remote_history::GroupDeleteKind::Recycle)?;
    let absence=trash_absence.context("trash absence proof missing")?;
    journal.reserve_trash_root(ready.root_id(),nonce,absence,&cap)?;let ticket=journal.arm_trash_root_create(ready.root_id(),nonce,absence)?;
    let(actual,readback)=create_fresh_trash_root(store,&ticket)?;journal.verify_created_trash_root(ticket,&actual,absence,readback)?;EnrolledManagementRoot::Trash(actual)},
  };
  journal.settle_owned_root_enrollment(activation,enrolled)
 }

impl ProbeReceipt {
 fn qualify(&self,scope:[u8;32],purpose:ProbePurpose,proof:[u8;32])->Result<DurableProbeOutcome>{
  let exact_archive=self.exact_archive;
  let collision_preserved=self.collision_preserved;
  let stale_move_refused=self.stale_move_refused;
  let occupied_move_refused=self.occupied_move_refused;
  let exact_listing=self.exact_listing;
  let restore_collision_refused=self.restore_collision_refused;
  let exact_restore=self.exact_restore;
  let stale_purge_refused=self.stale_purge_refused;
  let exact_purge=self.exact_purge;
  let exact_cleanup=self.exact_cleanup;
  ensure!(exact_archive&&collision_preserved&&stale_move_refused&&occupied_move_refused&&exact_listing&&restore_collision_refused&&exact_restore&&stale_purge_refused&&exact_purge&&exact_cleanup,"probe positive evidence incomplete");
  let history=QualifiedHistoryMove::measured(HistoryMoveObservation{scope,native_move_without_copy:exact_archive,source_version_condition_seen:exact_archive,
   occupied_target_refused:occupied_move_refused,stale_source_refused:stale_move_refused,loser_source_preserved:collision_preserved,
   exact_source_removed_and_target_readback:exact_archive,isolated_cleanup_verified:exact_cleanup})?;
  let permanent=QualifiedPermanentDelete::measured(PermanentDeleteObservation{scope,exact_object_version_condition_seen:exact_purge,
   stale_version_refused:stale_purge_refused,irreversible_provider_primitive:exact_purge,exact_absence_readback:exact_purge,isolated_cleanup_verified:exact_cleanup})?;
  let group=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:exact_restore&&exact_archive,no_payload_copy:exact_archive&&exact_restore,
   native_recycle_no_clobber:occupied_move_refused&&exact_archive,native_restore_no_clobber:restore_collision_refused&&exact_restore,
   permanent_delete_exact:exact_purge&&stale_purge_refused,exact_readbacks_and_negative_guards:collision_preserved&&exact_listing&&stale_move_refused&&exact_cleanup})?;
  let reactivation=cloudsync_base::remote_history::QualifiedHistoryReactivation::measured(cloudsync_base::remote_history::HistoryReactivationObservation{
    scope,exact_recycled_member_version:exact_restore,native_no_copy:exact_archive&&exact_restore,target_no_clobber:occupied_move_refused&&restore_collision_refused,
    exact_readback:exact_archive&&exact_restore&&exact_listing,negative_guard_verified:collision_preserved&&stale_move_refused&&exact_cleanup})?;
   Ok(DurableProbeOutcome{scope,purpose,proof,history,permanent,group,reactivation})
 }
}
 #[cfg(test)]
 #[test]
 fn explicit_synthetic_root_enrollment_requires_same_durable_probe_and_never_enables_policy()->Result<()>{
  // Synthetic only: real NTFS native parent/marker and real workspace state
  // authority; the actual product readiness is created only by Gate49.
  let d=tempfile::tempdir()?;let root=d.path().join("remote");fs::create_dir(&root)?;
  let root=root.canonicalize()?;let control=root.join(".cloudsync-direct");fs::create_dir(&control)?;
  fs::write(control.join("owner.json"),b"synthetic fixture owner")?;
  let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
  let marker_key=".cloudsync-direct/owner.json";
  let(path,parents)=direct_local_path_lease(&root,marker_key)?.context("fixture marker parent absent")?;
  let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("fixture native parent")?)?;
  let marker=open_observe(&path)?;let marker_receipt=receipt(&marker,marker_key)?;
  let proof=observation_digest(("fixture-direct-readiness",&root_id,&parent_id,&marker_receipt))?;
  let ready=DirectLocalProbeReadiness{roots:DirectLocalManagementRoots{scope:[1;32],owner:[2;32],root_id:root_id.clone(),history:None,trash:None},
   control_parent_id:parent_id.clone(),proof,_parents:parents,_marker:marker};
  let store=Store::Local(root.clone());let state=d.path().join("state");fs::create_dir(&state)?;
  let mut conn=cloudsync_workspace_state::open(&state)?;
  let probe=measure_explicit_owned_scope(&mut conn,&store,[1;32],[2;32],&root_id,".cloudsync-direct",&parent_id,ProbePurpose::ManagedRecycle,[3;32],proof,[7;32])?;
  assert!(enroll_confirmed_owned_root(cloudsync_workspace_state::open_existing(&state)?,&store,&ready,ProbePurpose::HistoryMoveAndArchive,probe.proof(),[4;32],[7;32]).is_err());
  assert!(absent(&root.join(".cloudsync-history"))?);
  assert!(inspect_confirmable_root_enrollment(&conn,&ready,ProbePurpose::ManagedRecycle,probe.proof(),[8;32]).is_err());
  assert_ne!(inspect_confirmable_root_enrollment(&conn,&ready,ProbePurpose::ManagedRecycle,probe.proof(),[7;32])?,[0;32]);
  let completed=enroll_confirmed_owned_root(conn,&store,&ready,ProbePurpose::ManagedRecycle,probe.proof(),[5;32],[7;32])?;
  assert_eq!(completed.probe_proof(),probe.proof());assert_ne!(completed.proof(),[0;32]);
  assert!(matches!(completed.root(),crate::remote_history_journal::EnrolledManagementRoot::Trash(_)));
  assert!(enroll_confirmed_owned_root(cloudsync_workspace_state::open_existing(&state)?,&store,&ready,ProbePurpose::ManagedRecycle,probe.proof(),[6;32],[7;32]).is_err());
  let conn=cloudsync_workspace_state::open_existing(&state)?;
  assert_eq!(conn.query_row("SELECT count(*) FROM remote_owned_capability_probe_activation WHERE phase=2",[],|r|r.get::<_,i64>(0))?,1);
  assert!(root.join(".cloudsync-trash/.cloudsync-trash-owner-v1").is_file());
  assert!(absent(&root.join(".cloudsync-history"))?);
  assert_eq!(fs::read(control.join("owner.json"))?,b"synthetic fixture owner");Ok(())
 }

/// Noncreating preview and confirm share the same exact positive receipt
/// decoder. Current owner revision/settings subject and readiness must equal
/// the original explicitly confirmed probe, not just its scope digest.
fn qualified_enrollment_probe(conn:&Connection,ready:&DirectLocalProbeReadiness,purpose:ProbePurpose,probe_proof:[u8;32],policy_subject:[u8;32])->Result<DurableProbeOutcome>{
 let scope=ready.scope();let owner=ready.owner();
 crate::remote_history_journal::require_history_policy_transition_settled(conn,scope,owner)?;
 let consumed=crate::remote_history_journal::probe_consumed_for_root(conn,scope,owner,probe_proof)?;
 ensure!(!consumed,"exact probe already consumed by root enrollment");
 match purpose{ProbePurpose::HistoryMoveAndArchive=>ensure!(ready.roots.history.is_none(),"history root already exists"),
 ProbePurpose::ManagedRecycle=>ensure!(ready.roots.trash.is_none(),"trash root already exists")};
  let (plan,dir_id,result):(Vec<u8>,String,Vec<u8>)=conn.query_row("SELECT plan,dir_id,result FROM remote_owned_capability_probe WHERE scope=?1 AND owner=?2 AND phase=2 AND result_b3=?3",
   params![::hex::encode(scope),::hex::encode(owner),::hex::encode(probe_proof)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  let (root_id,parent,parent_id,rel,actual_purpose,probe_readiness,probe_subject):(String,String,String,String,ProbePurpose,[u8;32],[u8;32])=serde_json::from_slice(&plan)?;
  ensure!(serde_json::to_vec(&(&root_id,&parent,&parent_id,&rel,actual_purpose,probe_readiness,probe_subject))?==plan&&root_id==ready.root_id()&&parent==ready.control_parent()&&parent_id==ready.control_parent_id()&&purpose==actual_purpose&&probe_readiness==ready.binding_proof()&&probe_subject==policy_subject&&policy_subject!=[0;32],"actual probe target/purpose/readiness changed");
  let result_decoded:ProbeReceipt=serde_json::from_slice(&result)?;
  ensure!(serde_json::to_vec(&result_decoded)?==result&&result_decoded.root_id==root_id&&result_decoded.parent_id==parent_id&&result_decoded.directory_id==dir_id,
   "actual probe native identity receipt changed");
  result_decoded.qualify(scope,purpose,probe_proof)

}

pub(crate) fn inspect_confirmable_root_enrollment(conn:&Connection,ready:&DirectLocalProbeReadiness,purpose:ProbePurpose,probe_proof:[u8;32],policy_subject:[u8;32])->Result<[u8;32]>{
 let _qualified=qualified_enrollment_probe(conn,ready,purpose,probe_proof,policy_subject)?;
 observation_digest(("CS/confirmable-owned-root/v1",ready.scope(),ready.owner(),ready.binding_proof(),purpose,probe_proof,policy_subject))
}
 /// Exact actual owner state and current native root/marker after successful
 /// policy CAS. Reconstitutes only original positive probe evidence; does not
 /// select a strategy, guess native history or allow another root.
 pub struct VerifiedActiveManagementRoute{
  scope:[u8;32],owner:[u8;32],root:crate::remote_history_journal::EnrolledManagementRoot,
  qualification:DurableProbeOutcome,native_warning_confirmed:bool,stamp:crate::remote_history_journal::ActiveManagementPolicyStamp,
 }
 impl VerifiedActiveManagementRoute{
  pub fn stamp(&self)->&crate::remote_history_journal::ActiveManagementPolicyStamp{&self.stamp}
  pub(crate) fn probe_proof(&self)->[u8;32]{self.qualification.proof()}
  pub(crate) fn scope(&self)->[u8;32]{self.scope}
  pub(crate) fn owner(&self)->[u8;32]{self.owner}
  pub fn native_warning_confirmed(&self)->bool{self.native_warning_confirmed}
  pub fn root(&self)->&crate::remote_history_journal::EnrolledManagementRoot{&self.root}
  pub fn history(&self)->Result<(&QualifiedHistoryMove,&QualifiedPermanentDelete)>{self.qualification.history()}
  pub fn managed_recycle(&self)->Result<(cloudsync_base::remote_recycle::ScopedOwnedRecycleCapabilities,&QualifiedHistoryGroup)>{self.qualification.managed_recycle()}
 }
 pub(crate) fn load_active_management_route(
  conn:&Connection,ready:&DirectLocalProbeReadiness,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp,
 )->Result<VerifiedActiveManagementRoute>{
  let mut routes=load_active_management_routes(conn,ready,stamp)?;
  ensure!(routes.len()==1,"single active route is not combined");
  Ok(routes.pop().unwrap())
 }
 pub fn load_active_management_routes(conn:&Connection,ready:&DirectLocalProbeReadiness,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp)->Result<Vec<VerifiedActiveManagementRoute>>{
  ensure!(stamp.readiness==ready.binding_proof(),"active policy actual native readiness differs");
  let scope=ready.scope();let owner=ready.owner();
  crate::remote_history_journal::require_active_management_bindings(conn,scope,owner,stamp)?.into_iter().map(|(probe,root,warn)|load_one_active_management_route(conn,ready,stamp,probe,root,warn)).collect()
 }
 fn load_one_active_management_route(conn:&Connection,ready:&DirectLocalProbeReadiness,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp,
  probe:[u8;32],root:crate::remote_history_journal::EnrolledManagementRoot,native_warning_confirmed:bool)->Result<VerifiedActiveManagementRoute>{
  let qualification=load_original_root_qualification(conn,ready,probe,&root)?;
  Ok(VerifiedActiveManagementRoute{scope:ready.scope(),owner:ready.owner(),root,qualification,native_warning_confirmed,stamp:stamp.clone()})
 }
 /// One exact original positive native measurement reconstructor, shared by
 /// active root activation and retained history read/cleanup. The latter
 /// exposes only the retained permanent-delete proof, never move authority.
 fn load_original_root_qualification(conn:&Connection,ready:&DirectLocalProbeReadiness,probe:[u8;32],root:&crate::remote_history_journal::EnrolledManagementRoot)
  ->Result<DurableProbeOutcome>{
  use crate::remote_history_journal::EnrolledManagementRoot;
  let scope=ready.scope();let owner=ready.owner();
  let purpose=match root{
   EnrolledManagementRoot::History(actual)=>{ensure!(ready.roots.history.as_ref()==Some(actual),"active history marker/root differs");ProbePurpose::HistoryMoveAndArchive},
   EnrolledManagementRoot::Trash(actual)=>{ensure!(ready.roots.trash.as_ref()==Some(actual),"active trash marker/root differs");ProbePurpose::ManagedRecycle},
  };
  // The previous readiness described actual absence before creation; the
  // activation row binds the resulting current root/marker readiness. Only
  // the same measured scope/current control directory can reuse evidence.
  let(plan,dir_id,result):(Vec<u8>,String,Vec<u8>)=conn.query_row("SELECT plan,dir_id,result FROM remote_owned_capability_probe WHERE scope=?1 AND owner=?2 AND phase=2 AND result_b3=?3",
   params![::hex::encode(scope),::hex::encode(owner),::hex::encode(probe)],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  let (root_id,parent,parent_id,rel,actual_purpose,old_readiness,policy_subject):(String,String,String,String,ProbePurpose,[u8;32],[u8;32])=serde_json::from_slice(&plan)?;
  ensure!(serde_json::to_vec(&(&root_id,&parent,&parent_id,&rel,actual_purpose,old_readiness,policy_subject))?==plan
   &&root_id==ready.root_id()&&parent==ready.control_parent()&&parent_id==ready.control_parent_id()
   &&actual_purpose==purpose&&old_readiness!=[0;32]&&policy_subject!=[0;32],"active original probe target differs");
  let result:ProbeReceipt=serde_json::from_slice(&result)?;
  ensure!(result.root_id==root_id&&result.parent_id==parent_id&&result.directory_id==dir_id,"active original probe identities differ");
  result.qualify(scope,purpose,probe)
 }
 /// Existing history-OFF root authority reconstructed from the original
 /// positive measured probe and exact current owner/root/OFF stamp. This is
 /// deliberately a DIFFERENT token from VerifiedActiveManagementRoute.
 /// Only browse/read and explicitly confirmed permanent cleanup may use it.
 pub(crate) struct VerifiedRetainedHistoryRoute{
  scope:[u8;32],owner:[u8;32],root:crate::remote_history_journal::ScopeProof,
  probe:[u8;32],permanent:QualifiedPermanentDelete,
  native_warning_confirmed:bool,stamp:crate::remote_history_journal::ActiveManagementPolicyStamp,
 }
 impl VerifiedRetainedHistoryRoute{
  pub(crate) fn scope(&self)->[u8;32]{self.scope}
  pub(crate) fn owner(&self)->[u8;32]{self.owner}
  pub(crate) fn root(&self)->&crate::remote_history_journal::ScopeProof{&self.root}
  pub(crate) fn probe_proof(&self)->[u8;32]{self.probe}
  pub(crate) fn permanent_delete(&self)->&QualifiedPermanentDelete{&self.permanent}
  pub fn stamp(&self)->&crate::remote_history_journal::ActiveManagementPolicyStamp{&self.stamp}
  pub fn native_warning_confirmed(&self)->bool{self.native_warning_confirmed}
 }
 pub(crate) fn load_retained_history_route(conn:&Connection,ready:&DirectLocalProbeReadiness,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp)
  ->Result<Option<VerifiedRetainedHistoryRoute>>{
  ensure!(stamp.readiness==ready.binding_proof(),"retained history actual native readiness differs");
  let scope=ready.scope();let owner=ready.owner();
  let Some(binding)=crate::remote_history_journal::require_retained_history_binding(conn,scope,owner,stamp)? else{
   ensure!(ready.roots().history().is_none(),"actual existing history root lacks retained provenance; HOLD");
   return Ok(None)
  };
  ensure!(binding.scope()==scope&&binding.owner()==owner&&binding.stamp()==stamp&&ready.roots().history()==Some(binding.root()),"retained history actual scope/root/policy differs");
  let actual=crate::remote_history_journal::EnrolledManagementRoot::History(binding.root().clone());
  let observed=load_original_root_qualification(conn,ready,binding.probe(),&actual)?;
  let(_,permanent)=observed.history()?;
  permanent.require_scope(scope)?;
  Ok(Some(VerifiedRetainedHistoryRoute{scope,owner,root:binding.root().clone(),probe:binding.probe(),permanent:*permanent,native_warning_confirmed:binding.native_warning_confirmed(),stamp:stamp.clone()}))
 }

// Both independent purpose-bound actual scope receipts are mandatory; do
// not synthesize combined capability from advertised support or policy.
pub fn qualify_active_reactivation<'a>(history:&'a VerifiedActiveManagementRoute,trash:&VerifiedActiveManagementRoute)->Result<&'a cloudsync_base::remote_history::QualifiedHistoryReactivation>{
 use crate::remote_history_journal::EnrolledManagementRoot;
 ensure!(history.scope==trash.scope&&history.owner==trash.owner&&history.stamp==trash.stamp&&matches!((&history.root,&trash.root),
  (EnrolledManagementRoot::History(h),EnrolledManagementRoot::Trash(t)) if h.root_id==t.root_id&&h.history_folder_id!=t.trash_folder_id),"combined active management scope differs");
 history.qualification.history()?;trash.qualification.managed_recycle()?;
 history.qualification.reactivation.require_scope(history.scope)?;
 trash.qualification.reactivation.require_scope(history.scope)?;
 Ok(&history.qualification.reactivation)
}
