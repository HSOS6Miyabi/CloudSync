use super::*;
/// Owned synthetic local NTFS archive + active→retained policy CAS. No
/// registered user process, UI activation or normal dispatcher readiness
/// claim. Native marker/move/purge are real; fixture owner/config/index
/// correlation is explicitly synthetic.
#[test]
fn retained_history_off_preserves_archives_and_only_explicit_purge_is_available()->Result<()>{
 use crate::remote_history_journal::{ActiveManagementPolicyStamp,EnrolledManagementRoot};
 use crate::remote_history_journal::flow::{archive_then_replace,ReplacementSourcePlan,VerifiedReplacement,observe_history_inventory,apply_history_purge,HistoryPurgeAction};
 use cloudsync_base::processor_policy::{Policy,Effective,ManagedWriteRecipe};
 use crate::workspace_policy_state::{InitialManagementPolicyDraft,open_owned_workspace_state};
 use cloudsync_base::remote_history::{CurrentFileVersion,history_status,HistoryFamily,ProviderHistory};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 let d=tempfile::tempdir()?;let root=d.path().join("remote");let local=d.path().join("local");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&local)?;let root=root.canonicalize()?;
 let w=cloudsync_base::model::Workspace::open(&local,&state)?;
 let scope=[81;32];let owner=[82;32];let store=Store::Local(root.clone());
 let binding=cloudsync_base::allow_roots::Binding::new("direct","fixture-retained-history","fixture-owned-root").map_err(|e|anyhow::anyhow!("fixture allow-roots binding: {e:?}"))?;
 let policy=Policy::new(binding,Effective::default(),vec![])?.with_history(true,Some(3),Default::default())?.for_initial_direct_processor_catalog()?;
 crate::workspace_policy_state::save_pair(&w.state,policy.clone(),4,false,None)?;
 let control=root.join(".cloudsync-direct");fs::create_dir(&control)?;
 fs::write(control.join("owner.json"),b"retained fixture only")?;
 let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
 let(path,parents)=direct_local_path_lease(&root,".cloudsync-direct/owner.json")?.context("fixture actual control parent")?;
 let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("fixture held parent")?)?;
 let marker=open_observe(&path)?;let marker_receipt=receipt(&marker,".cloudsync-direct/owner.json")?;
 let before=observation_digest(("fixture-retained-initial-readiness",&root_id,&parent_id,&marker_receipt))?;
 let mut ready=DirectLocalProbeReadiness{roots:DirectLocalManagementRoots{scope,owner,root_id:root_id.clone(),history:None,trash:None},
  control_parent_id:parent_id.clone(),proof:before,_parents:parents,_marker:marker};
 let mut conn=open_owned_workspace_state(&w,false)?.context("fixture existing state")?;
 let measured=super::probe::measure_explicit_owned_scope(&mut conn,&store,scope,owner,&root_id,".cloudsync-direct",&parent_id,
  super::probe::ProbePurpose::HistoryMoveAndArchive,[83;32],before,[84;32])?;
 let enrolled=super::probe::enroll_confirmed_owned_root(conn,&store,&ready,super::probe::ProbePurpose::HistoryMoveAndArchive,measured.proof(),[85;32],[84;32])?;
 let EnrolledManagementRoot::History(root_proof)=enrolled.root() else{bail!("fixture actual history root absent")};
 let root_proof=root_proof.clone();
 ready.roots.history=Some(root_proof.clone());ready.proof=observation_digest(("fixture-retained-resulting-readiness",&root_id,&parent_id,&marker_receipt,&root_proof))?;
 let old_stamp=ActiveManagementPolicyStamp{control_generation:4,policy_revision:1,split_revision:0,
  policy_digest:ManagedWriteRecipe::policy_digest(&policy)?,actual_config_owner_seal:[86;32],readiness:ready.binding_proof()};
 let mut conn=open_owned_workspace_state(&w,false)?.context("fixture enrolled state")?;
 // Explicit synthetic initial policy/owner correlation only; the OFF CAS
 // below is the actual production state bundle transaction under test.
 let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
 enrolled.bind_resulting_policy_in_tx(&tx,old_stamp.clone(),false)?;tx.commit()?;
 let routes=super::probe::load_active_management_routes(&conn,&ready,&old_stamp)?;
 assert_eq!(routes.len(),1);let(move_cap,_)=routes[0].history()?;
 let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let transport=LocalHistoryTransport::open(&store,&journal,&root_proof,scope,owner)?;
 let relative="fixture.txt";let old_bytes=b"archive retained";
 fs::write(root.join(relative),old_bytes)?;
 let(previous,logical)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,relative,old_bytes,&root_id)?;
 let current=CurrentFileVersion{logical_id:logical.logical_id,relative:relative.into(),object_id:previous.object_id,object_version:previous.object_version,stored_bytes:previous.stored_bytes};
 let live=b"current preserved";
 let source=ReplacementSourcePlan{logical_id:logical.logical_id,relative:relative.into(),native_source_identity:"fixture-static".into(),logical_bytes:live.len() as u64,logical_blake3:*blake3::hash(live).as_bytes(),source_proof:[87;32]};
 let enabled=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,Some(move_cap),true,Some(3),false);
 let outcome=archive_then_replace(&mut journal,&transport,move_cap,&enabled,"1234567890abcdef1234567890abcdef",&current,1001,&source,|_|Ok(()),|_|{
  let mut f=fs::OpenOptions::new().write(true).create_new(true).open(root.join(relative))?;f.write_all(live)?;f.sync_all()?;drop(f);
  let held=open_observe(&root.join(relative))?;let object=receipt(&held,relative)?;
  let exact=observation_digest(("fixture-retained-native-publication",&object,source.logical_blake3))?;
  Ok(VerifiedReplacement{logical_id:logical.logical_id,logical_bytes:source.logical_bytes,logical_blake3:source.logical_blake3,object,stored_relative:relative.into(),exact_publication_proof:exact})
 })?;
 let projection=journal.confirmed_history_projection(relative)?.context("fixture index projection")?;
 journal.settle_history_projected(&projection,[88;32])?;
 let archived=outcome.archived.archive_relative.clone();assert_eq!(fs::read(root.join(&archived))?,old_bytes);
 fs::write(root.join("foreign.bin"),b"foreign")?;
 let old=crate::workspace_policy_state::load_verified_explorer_processor_policy(&w.state)?.context("fixture current policy")?;
 let draft=InitialManagementPolicyDraft::prepare_history_disable(old,None,(4,1,0))?;
 let next=draft.next();
 let off=ActiveManagementPolicyStamp{control_generation:next.control_generation,policy_revision:next.policy.revision(),split_revision:0,
  policy_digest:next.policy_digest.clone(),actual_config_owner_seal:[89;32],readiness:ready.binding_proof()};
 let mut wrong=off.clone();wrong.readiness=[90;32];
 assert!(draft.commit_history_disabled_retained(&w,&routes,&old_stamp,&wrong,[91;32]).is_err());
 assert!(crate::workspace_policy_state::load_verified_explorer_processor_policy(&w.state)?.unwrap().policy.history_enabled());
 draft.commit_history_disabled_retained(&w,&routes,&old_stamp,&off,[91;32])?;
 let actual=crate::workspace_policy_state::load_verified_explorer_processor_policy(&w.state)?.unwrap();
 assert!(!actual.policy.history_enabled());assert_eq!(actual.policy.history_max_versions(),Some(3));assert_eq!(actual.control_generation,5);assert_eq!(actual.policy.revision(),1);
 assert_eq!(actual.policy,policy.clone().with_history(false,Some(3),policy.history_strategy())?);
 assert_eq!(fs::read(root.join(&archived))?,old_bytes);assert_eq!(fs::read(root.join(relative))?,live);
 let conn=open_owned_workspace_state(&w,false)?.context("fixture retained state")?;
 assert!(super::probe::load_active_management_routes(&conn,&ready,&off).is_err());
 assert!(super::probe::load_retained_history_route(&conn,&ready,&old_stamp).is_err());
 let retained=super::probe::load_retained_history_route(&conn,&ready,&off)?.context("actual retained root proof absent")?;
 assert_eq!(retained.root(),&root_proof);assert_eq!(retained.probe_proof(),routes[0].probe_proof());assert_eq!(retained.stamp(),&off);
 // A generic old setter cannot strand the retained root by changing its
 // current stamp without the actual same-root owner policy CAS.
 let unrelated=actual.policy.clone().with_history_recent_delete_seconds(7200)?;
 assert!(crate::workspace_policy_state::save_pair(&w.state,unrelated,6,false,None).is_err());
 let fresh=LocalHistoryTransport::open(&store,&journal,retained.root(),scope,owner)?;
 let inventory=observe_history_inventory(&journal,&fresh)?;let preview=inventory.purge_preview()?;
 assert_eq!(preview.count,1);
 let disabled=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,None,false,Some(3),false);
 assert!(!disabled.enabled);
 let purgeop=["abcdef0123456789abcdef0123456789".into()];
 assert!(apply_history_purge(&mut journal,&fresh,retained.permanent_delete(),&disabled,HistoryPurgeAction::ConfirmedAll{preview:&preview,irreversible_confirmed:false},&purgeop).is_err());
 assert_eq!(fs::read(root.join(&archived))?,old_bytes);
 assert_eq!(apply_history_purge(&mut journal,&fresh,retained.permanent_delete(),&disabled,HistoryPurgeAction::ConfirmedAll{preview:&preview,irreversible_confirmed:true},&purgeop)?,1);
 assert!(absent(&root.join(&archived))?);assert_eq!(fs::read(root.join(relative))?,live);assert_eq!(fs::read(root.join("foreign.bin"))?,b"foreign");
 assert_eq!(observe_history_inventory(&journal,&fresh)?.purge_preview()?.count,0);
 assert!(super::probe::load_retained_history_route(&conn,&ready,&off)?.is_some(),"cleanup must not delete retained root authority");Ok(())
}
