//! Common recycle transport adapter boundary, independent of processor family.
//! Native capability advertisement is not actual workspace permission or
//! destructive authorization. Native missing operations never select CS trash.
use anyhow::{ensure,Result};
use cloudsync_base::remote_recycle::{RecycleAdvertisement,RecycleViewOrigin};
use cloudsync_base::remote_history::{HistoryGroupReceipt,QualifiedHistoryGroup};
use crate::remote_history_journal::ArmedHistoryGroupMember;

/// Actual scoped native receipt, or own CS remote recycle item. Stable locator
/// is opaque provider identity, not a caller-supplied arbitrary path. The
/// group ties each current file and its CS history to its immutable logical ID.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct RecycledObject{
 pub scope:[u8;32],pub group:String,pub logical_id:[u8;32],
 pub original_relative:String,pub former_relative:String,pub locator:String,pub object_id:String,
 pub object_version:String,pub stored_bytes:Option<u64>,
}
impl RecycledObject{
 pub(crate) fn validate(&self,scope:[u8;32])->Result<()>{
  ensure!(scope!=[0;32]&&self.scope==scope&&self.logical_id!=[0;32]
    &&self.group.len()==32&&self.group.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
    &&crate::model::valid_path(&self.original_relative)&&crate::model::valid_path(&self.former_relative)
    &&[&self.locator,&self.object_id,&self.object_version].iter().all(|s|!s.is_empty()&&s.len()<=4096),"invalid recycle object receipt");
  Ok(())
 }
}
#[derive(Clone,Debug)]
pub(crate) struct RecycleCensus{
 pub origin:RecycleViewOrigin,
 /// Complete only for declared provenance and actual selected workspace.
 /// OwnedNativeReceiptIndex is not complete provider recycle-bin enumeration.
 pub complete_for_view:bool,
 pub items:Vec<RecycledObject>,
}
/// Restore naming choice applies to the whole logical group. Never infer same
/// logical ID from a filename or silently merge with a replacement file.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum RestoreDestination{Original,ExplicitAlternate{relative:String}}
impl RestoreDestination{
 pub(crate) fn validate(&self)->Result<()>{
  if let Self::ExplicitAlternate{relative}=self{
   ensure!(crate::model::valid_path(relative)&&!crate::model::has_reserved_dot_segment(relative),"invalid explicit alternate restore path");
  }
  Ok(())
 }
}
/// Orthogonal common group mutation. A permanent-only driver never needs
/// a recycle root or a fabricated native/managed recycle origin.
pub(crate) trait GroupMutationTransport{
 /// Resolve the durable ordinary representation before any irreversible arm.
 /// Root-relative adapters must refuse encoded or packed current objects.
 fn validate_current_layout(&self,current:&crate::remote_history_logical_identity::LogicalIdentity)->Result<()>{
  crate::remote_history_transport::require_root_relative_current(current)
 }

 fn scope(&self)->[u8;32];
 fn owner(&self)->[u8;32];
 fn root_id(&self)->&str;
 fn mutate_group_member(&self,journal:&HistoryJournal,ticket:ArmedHistoryGroupMember,qualification:&QualifiedHistoryGroup)->Result<HistoryGroupReceipt>;
}
/// Exact physical current destination from an actual owner preflight.
 /// The user chooses only the logical restore name. No raw IPC physical
 /// locator is accepted; the transport derives it from durable membership.
 #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
 #[serde(deny_unknown_fields)]
 pub(crate) struct RestoreStoredLayout{
  pub(crate) scope:[u8;32],pub(crate) owner:[u8;32],pub(crate) root_id:String,pub(crate) group_op:String,
  pub(crate) logical:String,pub(crate) stored:String,pub(crate) parent_id:String,pub(crate) content_b3:[u8;32],
 }
/// Read-only exact planned archive directories inside the already-owned
 /// history root. Only the first missing directory has an existing native
 /// parent. Descendant IDs must come from actual creation receipts, never
 /// guessed or adopted by path during confirmation.
 #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize)]
 pub(crate) struct RestoreArchiveParents{
  pub(crate) scope:[u8;32],pub(crate) owner:[u8;32],pub(crate) group_op:String,pub(crate) history_root_id:String,
  pub(crate) first_parent_id:String,pub(crate) missing:Vec<String>,
 }
 impl RestoreArchiveParents{
  pub(crate) fn validate(&self,scope:[u8;32],owner:[u8;32],op:&str,root:&ScopeProof,plan:&HistoryGroupRestorePlan)->Result<()>{
   ensure!(self.scope==scope&&self.owner==owner&&self.group_op==op&&self.history_root_id==root.history_folder_id&&!self.first_parent_id.is_empty()
    &&!self.missing.is_empty()&&self.missing.len()<=128,"alternate archive parent scope/extent differs");
   ensure!(matches!(&plan.choice,cloudsync_base::remote_history::GroupRestoreChoice::Alternate{explicit_user_choice:true,..}),"new restore archive parent requires explicit alternate path");
   let mut previous=None::<&str>;
   for path in &self.missing{
    ensure!(crate::model::valid_path(path)&&!crate::model::has_reserved_dot_segment(path)&&path.split('/').count()<=128,"invalid planned archive directory");
    if let Some(parent)=previous{ensure!(path.rsplit_once('/').map(|(p,_)|p)==Some(parent),"planned archive directories not a single exact chain")}
    previous=Some(path);
   }
   let final_parent=previous.unwrap();
   ensure!(plan.target_relatives.len()>1&&plan.target_relatives[..plan.target_relatives.len()-1].iter().all(|v|
    v.strip_prefix(".cloudsync-history/").and_then(|t|t.rsplit_once('/').map(|(p,_)|p))==Some(final_parent)),
    "planned archive directory not exact group archive target parent");
   Ok(())
  }
 }
 pub(crate) struct RestorePreparation{
  pub(crate) preview:[u8;32],pub(crate) layout:Option<RestoreStoredLayout>,pub(crate) parents:Option<RestoreArchiveParents>,
  pub(crate) current_parent:Option<String>,
 }
pub(crate) trait RecycleTransport:GroupMutationTransport{
 fn origin(&self)->RecycledGroupOrigin;
 fn history_proof(&self)->Option<&ScopeProof>;
 fn advertisement(&self)->RecycleAdvertisement;
 /// Exact selected-workspace observation. Unknown/partial results must not
 /// be reported as an empty complete inventory. Journal-only views explicitly
 /// identify that provenance; they do not claim a provider list response.
 fn census(&self,journal:&HistoryJournal)->Result<RecycleGroupInventory>;
 fn restore_preflight(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<[u8;32]>;
 fn restore_preflight_bound(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<([u8;32],Option<RestoreStoredLayout>)>{
  Ok((self.restore_preflight(journal,record,plan)?,None))
 }
 /// Read-only preview. Default existing-target routes cannot create any
 /// archive parent. Thin adapters report actual first absence and parent ID.
 fn restore_preparation(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<RestorePreparation>{
  let(preview,layout)=self.restore_preflight_bound(journal,record,plan)?;
  Ok(RestorePreparation{preview,layout,parents:None,current_parent:None})
 }
 fn observe_restore_archive_parent(&self,_journal:&HistoryJournal,_relative:&str)->Result<Option<String>>{
  anyhow::bail!("restore archive directory creation unqualified")
 }
 fn create_restore_archive_parent(&self,_journal:&HistoryJournal,_ticket:&crate::remote_history_journal::HistoryDirectoryReservation)->Result<String>{
  anyhow::bail!("restore archive directory creation unqualified")
 }
 fn reactivate_preflight(&self,journal:&HistoryJournal,authority:&RecentHistoryAuthority,record:&RecycledGroupRecord,plan:&ReactivateHistoryPlan)->Result<[u8;32]>;
 /// Bounded readback of an actual recorded native/owned recycle object.
 /// No unqualified locator redirect and no whole-file temporary copy.
 fn preview_range(&self,item:&RecycledObject,offset:u64,length:u64,out:&mut dyn std::io::Write)->Result<u64>;
 /// Consume a one-use durable member ticket and scope qualification.
 /// The restore destination must be part of the actual armed group plan; an
 /// unbound caller alternate cannot authorize a native rename or merge.
 fn reactivate_member(&self,journal:&HistoryJournal,authority:&RecentHistoryAuthority,ticket:ArmedHistoryReactivationMember,qualification:&QualifiedHistoryReactivation)->Result<HistoryGroupReceipt>;
}

// Common logical group-to-storage action plan for CS-owned ordinary objects.
// No provider name, native recycle operation, pack-member payload or GC policy.
// Adapter still must verify actual physical root, parent, ID/version and bytes.
use cloudsync_base::remote_history::{HistoryGroupAction, HistoryGroupMember};
use cloudsync_base::remote_recycle::{RecycleMemberKind, recycle_group_member_path};
use crate::remote_history_journal::ArmedHistoryReactivationMember;
pub(crate) enum OwnedRecycleLeafPlan {
 Move { source:String,target:String,action:HistoryGroupAction },
 Purge { source:String },
}
fn own_member_path(op:&str,member:&HistoryGroupMember)->Result<String>{
 let kind=match member{HistoryGroupMember::Current(_)=>RecycleMemberKind::Current,HistoryGroupMember::Archived(_)=>RecycleMemberKind::History};
 recycle_group_member_path(op,kind,member.relative())
}
pub(crate) fn owned_group_leaf_plan(ticket:&ArmedHistoryGroupMember)->Result<OwnedRecycleLeafPlan>{
 ensure!(ticket.owned_trash().is_some(),"native recycle origin cannot use CS-owned action");
 let trash=own_member_path(ticket.op(),ticket.member())?;
 match ticket.action(){
  HistoryGroupAction::Recycle=>Ok(OwnedRecycleLeafPlan::Move{source:ticket.member().relative().into(),target:trash,action:ticket.action()}),
  HistoryGroupAction::Restore=>{
   ensure!(ticket.recycle_locator()==Some(trash.as_str()),"owned recycle locator differs");
   let target=ticket.restore_target().ok_or_else(|| anyhow::anyhow!("durable restore target absent"))?;
   Ok(OwnedRecycleLeafPlan::Move{source:trash,target:target.into(),action:ticket.action()})
  }
  HistoryGroupAction::PurgeRecycle=>{
   ensure!(ticket.recycle_locator()==Some(trash.as_str()),"owned recycle purge locator differs");
   Ok(OwnedRecycleLeafPlan::Purge{source:trash})
  },
  _=>anyhow::bail!("not an owned recycle group action"),
 }
}
pub(crate) fn owned_reactivation_leaf_plan(ticket:&ArmedHistoryReactivationMember)->Result<OwnedRecycleLeafPlan>{
 let source=own_member_path(ticket.op(),ticket.member())?;
 ensure!(ticket.recycle_locator()==source&&ticket.target().starts_with(".cloudsync-history/"),
  "owned reactivation source/target differs");
 Ok(OwnedRecycleLeafPlan::Move{source,target:ticket.target().into(),action:HistoryGroupAction::ReactivateHistory})
}

// Shared middle-layer census join. A physical provider listing alone cannot
// identify logical groups. Conversely, durable rows alone cannot prove a
// complete owned namespace. Compare exact cardinality, generated location,
// stored version, ID, and known extent, refusing duplicate or foreign leaves.
use crate::remote_history_transport::HistoryObjectReceipt;
use crate::remote_history_journal::{HistoryJournal,RecentHistoryAuthority,ScopeProof};
use cloudsync_base::remote_history::{HistoryGroupLocation,HistoryGroupRestorePlan,ReactivateHistoryPlan,QualifiedHistoryReactivation};
use cloudsync_base::remote_recycle::{RecycledGroupRecord,RecycleGroupInventory,RecycledGroupOrigin};
pub(crate) fn owned_recycle_inventory(scope:[u8;32],owner:[u8;32],sequence:u64,
 records:Vec<RecycledGroupRecord>,actual:Vec<HistoryObjectReceipt>)->Result<RecycleGroupInventory>{
 let mut by_path=std::collections::BTreeMap::new();
 let mut ids=std::collections::BTreeSet::new();
 for item in actual{
  item.validate()?;
  ensure!(ids.insert(item.object_id.clone())&&by_path.insert(item.relative.clone(),item).is_none(),"duplicate owned recycle actual leaf");
 }
 for record in &records{
  ensure!(record.origin==RecycledGroupOrigin::Managed&&record.receipts.len()==record.plan.members.len(),"owned recycle group metadata differs");
  for(member,receipt)in record.plan.members.iter().zip(&record.receipts){
   let expected=own_member_path(&record.group_op,member)?;
   let HistoryGroupLocation::Recycled{locator,object_id,object_version}=&receipt.location else{anyhow::bail!("owned recycle member receipt is not recycled")};
   ensure!(locator==&expected,"owned recycle receipt locator differs");
   let got=by_path.remove(&expected).ok_or_else(||anyhow::anyhow!("owned recycle actual leaf absent"))?;
   let bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
   ensure!(&got.object_id==object_id&&&got.object_version==object_version&&bytes.is_none_or(|n|got.stored_bytes==Some(n)),"owned recycle actual generation/extent differs");
  }
 }
 ensure!(by_path.is_empty(),"unregistered owned recycle file");
 RecycleGroupInventory::from_complete_observation(scope,owner,sequence,RecycledGroupOrigin::Managed,records,true)
}

