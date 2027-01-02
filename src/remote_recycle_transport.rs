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
use cloudsync_base::remote_history::{HistoryGroupLocation,HistoryGroupRestorePlan,HistoryStatus,ReactivateHistoryPlan,QualifiedHistoryReactivation,recent_window_ms};
use cloudsync_base::remote_recycle::{NativeDeletionObservation,NativeRecyclePresence,PackedManagementDisposition,RecentReactivationStatus,RecycledGroupRecord,RecycleGroupInventory,RecycledGroupOrigin,RecycleOpEvidence,RecycleRoute,RecycleStatus,RecycleStrategy,ScopedOwnedRecycleCapabilities,ScopedRecycleCapabilities,UnqualifiedNativeTrashMember,packed_management_disposition,recent_reactivation_status,recycle_delete_delay_ms,recycle_status_for_strategy};

/// Strictly forbid account-wide provider `emptyTrash` endpoints or locators
/// anywhere in the shared recycle transport layer.
pub(crate) fn forbid_account_wide_empty_trash_locator(locator:&str)->Result<()>{
 // Only reserved operation names or actual endpoint shapes are forbidden,
 // not substrings of ordinary opaque item identifiers or user filenames.
 // This guard never supplies native endpoint or conditional-write authority.
 let lower=locator.to_ascii_lowercase();
 let endpoint=if lower.starts_with("http://")||lower.starts_with("https://")||lower.starts_with("native://"){
  Some(reqwest::Url::parse(&lower)?)
 }else{None};
 let route=endpoint.as_ref().map(|url|url.path()).unwrap_or(&lower).trim_end_matches('/');
 let account_route=endpoint.as_ref().is_some_and(|url|url.scheme()=="native"&&url.host_str()==Some("account")
  &&matches!(route,"/trash"|"/emptytrash"|"/empty_trash"|"/empty-trash"));
 ensure!(
  !matches!(lower.as_str(),"emptytrash"|"empty_trash"|"empty-trash")&&!account_route
   &&!matches!(route,"/drive/v3/files/trash"|"/files/trash"|"files/trash"),
  "account-wide provider emptyTrash is strictly forbidden"
 );
 Ok(())
}

/// Shared native-origin per-member leaf action plan. Unlike CS-owned trash,
/// native recycle never supports second-tier reactivation (`ReactivateHistory`)
/// and never maps to an account-wide `emptyTrash` call.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) enum NativeRecycleLeafPlan{
 Trash{source_id:String,source_version:String,relative:String},
 Restore{source_id:String,source_version:String,locator:String,target:String},
 PermanentDelete{source_id:String,source_version:String,locator:String},
}
/// All selected groups' locator evidence is checked before any durable
/// purge arm. Managed locators are the exact generated member paths, never
/// subjected to heuristic provider-endpoint string tests. Native locators
/// still require each provider's separately qualified leaf action and
/// fresh member observation before dispatch; this is only an early refusal.
pub(crate) fn preflight_recycle_purge_batch(origin:RecycledGroupOrigin,records:&[RecycledGroupRecord])->Result<()>{
 for record in records{
  ensure!(record.origin==origin&&record.receipts.len()==record.plan.members.len(),"recycle selected origin or member count changed");
  for(member,receipt)in record.plan.members.iter().zip(&record.receipts){
   let HistoryGroupLocation::Recycled{locator,..}=&receipt.location else{anyhow::bail!("exact recycle receipt missing")};
   match origin{
    RecycledGroupOrigin::Managed=>ensure!(locator==&own_member_path(&record.group_op,member)?,"owned recycle purge locator differs"),
    RecycledGroupOrigin::Native=>forbid_account_wide_empty_trash_locator(locator)?,
   }
  }
 }
 Ok(())
}
pub(crate) fn native_group_leaf_plan(ticket:&ArmedHistoryGroupMember)->Result<NativeRecycleLeafPlan>{
 ensure!(ticket.owned_trash().is_none(),"CS-owned trash origin cannot use native recycle leaf plan");
 ensure!(!ticket.source_id().is_empty()&&!ticket.source_version().is_empty(),"native recycle leaf requires exact source ID and version");
 match ticket.action(){
  HistoryGroupAction::Recycle=>Ok(NativeRecycleLeafPlan::Trash{
   source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),relative:ticket.member().relative().into(),
  }),
  HistoryGroupAction::Restore=>{
   let locator=ticket.recycle_locator().ok_or_else(||anyhow::anyhow!("native recycle locator absent"))?;
   forbid_account_wide_empty_trash_locator(locator)?;
   let target=ticket.restore_target().ok_or_else(||anyhow::anyhow!("durable native restore target absent"))?;
   Ok(NativeRecycleLeafPlan::Restore{
    source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),locator:locator.into(),target:target.into(),
   })
  }
  HistoryGroupAction::PurgeRecycle=>{
   let locator=ticket.recycle_locator().ok_or_else(||anyhow::anyhow!("native recycle purge locator absent"))?;
   forbid_account_wide_empty_trash_locator(locator)?;
   Ok(NativeRecycleLeafPlan::PermanentDelete{
    source_id:ticket.source_id().into(),source_version:ticket.source_version().into(),locator:locator.into(),
   })
  }
  HistoryGroupAction::ReactivateHistory=>anyhow::bail!("native recycle origin strictly forbids second-tier history reactivation"),
  _=>anyhow::bail!("not a native recycle group action"),
 }
}

/// One-click history pruning contract. Versioning is toggleable, retention
/// count is configurable (positive integer), and one-click pruning of old
/// CS-owned history permanently deletes archived versions directly without
/// ever entering the recycle bin or touching current files / native versions.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum HistoryPruneMode{
 ExcessAboveLimit(u32),
 PruneAllOwnedOldVersions,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct HistoryPruneContract{
 pub versioning_enabled:bool,
 pub configured_max_versions:Option<u32>,
 pub mode:HistoryPruneMode,
 pub bypasses_recycle_bin:bool,
}
impl HistoryPruneContract{
 pub(crate) fn new(versioning_enabled:bool,configured_max_versions:Option<u32>,mode:HistoryPruneMode)->Result<Self>{
  ensure!(configured_max_versions!=Some(0),"history retention count must be positive when configured");
  if let HistoryPruneMode::ExcessAboveLimit(limit)=mode{
   ensure!(limit>0,"history prune retention limit must be positive");
  }
  Ok(Self{versioning_enabled,configured_max_versions,mode,bypasses_recycle_bin:true})
 }
}

/// Reference closure guard for CS-owned Data Packing. Physical pack GC is
/// strictly blocked while ANY live, history, trash, unknown/pending, or
/// retained-generation reference exists, and never routes a pack into a
/// provider native recycle bin.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub(crate) struct PackedReferenceClosure{
 pub live_refs:usize,
 pub history_refs:usize,
 pub trash_refs:usize,
 pub unknown_or_pending_refs:usize,
 pub retained_generation_refs:usize,
}
impl PackedReferenceClosure{
 pub(crate) fn total_active_refs(self)->usize{
  self.live_refs
   .saturating_add(self.history_refs)
   .saturating_add(self.trash_refs)
   .saturating_add(self.unknown_or_pending_refs)
   .saturating_add(self.retained_generation_refs)
 }
 pub(crate) fn can_gc_physical_pack(self,permanent_delete_qualified:bool)->bool{
  permanent_delete_qualified&&self.total_active_refs()==0
 }
}

/// Complete evaluated shared recycle mode & preprocessor combination policy.
/// Enforces:
/// - Native-capable defaults to NativeProvider (switchable to CS-own);
///   non-native defaults to CS-own OFF (user can opt in).
/// - Adjustable first-tier delete delay (default 4s / 4000ms) for all routes;
///   native recycle route gets ONLY this first tier.
/// - Adjustable second-tier SQLite recent-deletion lookup (default 3600s)
///   ONLY for active CS-own + history ON.
/// - Packing interaction: native recycle route disables history/recycle on
///   packed members (unlist logical ref only for qualified GC); CS-own uses
///   full reference closure protection.
/// - Account-wide `emptyTrash` is strictly forbidden.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) struct RecycleCombinationPolicy{
 pub recycle_status:RecycleStatus,
 pub history_status:HistoryStatus,
 pub delete_delay_ms:u64,
 pub recent_delete_window_ms:u64,
 pub recent_reactivation:RecentReactivationStatus,
 pub second_tier_sqlite_lookup_active:bool,
 pub packed_disposition:PackedManagementDisposition,
 pub is_packed_member:bool,
 pub account_wide_empty_trash_forbidden:bool,
}
impl RecycleCombinationPolicy{
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn evaluate(
  restic_family:bool,scope:[u8;32],native_ad:RecycleAdvertisement,
  actual_native:Option<ScopedRecycleCapabilities>,owned_cap:Option<ScopedOwnedRecycleCapabilities>,
  requested_strategy:RecycleStrategy,recycle_requested:Option<bool>,view:RecycleViewOrigin,
  history_status:HistoryStatus,delete_delay_seconds:u32,recent_delete_window_seconds:u32,
  is_packed_member:bool,
 )->Result<Self>{
  let delete_delay_ms=recycle_delete_delay_ms(delete_delay_seconds)?;
  let recent_delete_window_ms=recent_window_ms(recent_delete_window_seconds)?;
  let recycle_status=recycle_status_for_strategy(
   restic_family,scope,native_ad,actual_native,owned_cap,requested_strategy,recycle_requested,view,
  );
  let recent_reactivation=recent_reactivation_status(&history_status,&recycle_status);
  let packed_disposition=packed_management_disposition(&history_status,&recycle_status);
  let second_tier_sqlite_lookup_active=!is_packed_member
   &&recent_reactivation==RecentReactivationStatus::Active
   &&recycle_status.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)
   &&recycle_status.route==RecycleRoute::ManagedEnabled
   &&recycle_status.effective_enabled==Some(true)
   &&history_status.enabled;
  if recycle_status.selected_strategy==Some(RecycleStrategy::NativeProvider){
   ensure!(!second_tier_sqlite_lookup_active&&recent_reactivation==RecentReactivationStatus::NotApplicableNative,
    "native recycle route must never activate second-tier SQLite recent lookup");
  }
  Ok(Self{
   recycle_status,history_status,delete_delay_ms,recent_delete_window_ms,
   recent_reactivation,second_tier_sqlite_lookup_active,packed_disposition,
   is_packed_member,account_wide_empty_trash_forbidden:true,
  })
 }
 /// Packed members on native recycle route do NOT support history or recycle;
 /// they may only unlist their logical reference for qualified physical GC.
 pub(crate) fn allows_ordinary_group_recycle(&self)->bool{
  !self.is_packed_member
   &&self.recycle_status.effective_enabled==Some(true)
   &&self.recycle_status.operations.send==RecycleOpEvidence::Qualified
 }
 /// Packed members on CS-own route use reference-based history/recycle;
 /// native route drops logical ref only.
 pub(crate) fn packed_allows_history_or_recycle(&self)->(bool,bool){
  match self.packed_disposition{
   PackedManagementDisposition::ManagedReferences{history,recycle}=>(history,recycle),
   PackedManagementDisposition::UnlistOnlyNoHistoryOrRecycle|PackedManagementDisposition::Hold=>(false,false),
  }
 }
 /// True when provider reports native recycle absent and default leaves CS-own OFF.
 pub(crate) fn is_non_native_default_off(&self)->bool{
  self.recycle_status.native_presence==NativeRecyclePresence::Absent
   &&self.recycle_status.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)
   &&self.recycle_status.route==RecycleRoute::ManagedOff
   &&self.recycle_status.effective_enabled==Some(false)
 }
}

/// Shared middle-layer native-origin census join. Rejects OneDrive-style
/// `DeletedFacetOnly` observations (read-only evidence, never restorable or
/// purgeable proof), rejects `emptyTrash` locators, and requires exact
/// selected-root ancestor chains matching durable group receipts.
pub(crate) fn native_recycle_inventory(
 scope:[u8;32],owner:[u8;32],sequence:u64,root_id:&str,
 records:Vec<RecycledGroupRecord>,observed:Vec<UnqualifiedNativeTrashMember>,
)->Result<RecycleGroupInventory>{
 ensure!(!root_id.is_empty()&&root_id.len()<=256,"native recycle root ID required");
 let mut by_id=std::collections::BTreeMap::new();
 for member in observed{
  ensure!(member.observation==NativeDeletionObservation::ProviderTrash,
   "DeletedFacetOnly observation cannot qualify a native recycle inventory");
  ensure!(member.root_id==root_id,"native recycle observed member outside selected root");
  ensure!(member.chain.first().is_some_and(|root|root.object_id==root_id&&root.directory&&!root.deleted_or_trashed),
   "native recycle ancestor chain does not start at live selected root");
  let leaf=member.chain.last().ok_or_else(||anyhow::anyhow!("native recycle leaf missing"))?;
  ensure!(leaf.deleted_or_trashed&&!leaf.object_id.is_empty()&&!leaf.object_version.is_empty(),
   "native recycle leaf is not positively trashed");
  ensure!(by_id.insert(leaf.object_id.clone(),(leaf.object_version.clone(),member.stored_bytes)).is_none(),
   "duplicate native recycle observed object ID");
 }
 for record in &records{
  ensure!(record.origin==RecycledGroupOrigin::Native&&record.receipts.len()==record.plan.members.len(),
   "native recycle group metadata differs");
  for(member,receipt)in record.plan.members.iter().zip(&record.receipts){
   let HistoryGroupLocation::Recycled{locator,object_id,object_version}=&receipt.location else{
    anyhow::bail!("native recycle member receipt is not recycled");
   };
   forbid_account_wide_empty_trash_locator(locator)?;
   let(obs_ver,obs_bytes)=by_id.remove(object_id).ok_or_else(||anyhow::anyhow!("native recycle observed member absent"))?;
   let expected_bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
   ensure!(&obs_ver==object_version&&expected_bytes.is_none_or(|n|obs_bytes==Some(n)),
    "native recycle observed version or extent differs");
  }
 }
 ensure!(by_id.is_empty(),"unregistered native recycle member in selected scope");
 RecycleGroupInventory::from_complete_observation(scope,owner,sequence,RecycledGroupOrigin::Native,records,true)
}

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

