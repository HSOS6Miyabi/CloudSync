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
    &&cloudsync_base::model::valid_path(&self.original_relative)&&cloudsync_base::model::valid_path(&self.former_relative)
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
   ensure!(cloudsync_base::model::valid_path(relative)&&!cloudsync_base::model::has_reserved_dot_segment(relative),"invalid explicit alternate restore path");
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
    ensure!(cloudsync_base::model::valid_path(path)&&!cloudsync_base::model::has_reserved_dot_segment(path)&&path.split('/').count()<=128,"invalid planned archive directory");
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
 pub struct RestorePreparation{
  pub preview:[u8;32],pub(crate) layout:Option<RestoreStoredLayout>,pub(crate) parents:Option<RestoreArchiveParents>,
  pub(crate) current_parent:Option<String>,
 }
pub trait RecycleTransport:GroupMutationTransport{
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
pub(crate) fn own_member_path(op:&str,member:&HistoryGroupMember)->Result<String>{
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
use cloudsync_base::remote_history::{GroupDeleteKind,HistoryGroupLocation,HistoryGroupRestorePlan,HistoryStatus,QualifiedPermanentDelete,ReactivateHistoryPlan,QualifiedHistoryReactivation,recent_window_ms};
use cloudsync_base::remote_recycle::{NativeDeletionObservation,NativeRecyclePresence,PackedManagementDisposition,RecentReactivationStatus,RecycledGroupRecord,RecycleGroupInventory,RecycledGroupOrigin,RecycleOpEvidence,RecycleOperations,RecyclePurgePreview,RecyclePurgeSelection,RecycleRoute,RecycleStatus,RecycleStrategy,ScopedOwnedRecycleCapabilities,ScopedRecycleCapabilities,UnqualifiedNativeTrashMember,packed_management_disposition,recent_reactivation_status,recycle_delete_delay_ms,recycle_status_for_strategy};
use std::collections::{BTreeMap,BTreeSet};

fn valid_identity_token(value:&str,max_len:usize)->bool{
 !value.is_empty()&&value.len()<=max_len&&!value.chars().any(char::is_control)&&value.trim()==value
}

/// Conditional write precondition requires a strong, single ETag / exact
/// version token. Missing, weak (`W/...`), wildcard (`*`), or comma-separated
/// multi-ETag values must refuse before any provider dispatch.
pub(crate) fn validate_strong_conditional_etag(etag:&str)->Result<()>{
 ensure!(valid_identity_token(etag,1024),"conditional ETag/version is missing or malformed");
 ensure!(etag!="*"&&!etag.starts_with("W/")&&!etag.starts_with("w/")&&!etag.contains(','),
  "weak, wildcard, or duplicate conditional ETag is strictly forbidden");
 Ok(())
}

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

/// Per-object conditional metadata & parent/descendant precondition required
/// before minting or consuming a `RecycleMutationPermit`. Providers are
/// non-transactional across batches, so every single object must carry its
/// exact strong ETag/version and parent/leaf precondition.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConditionalObjectPrecondition{
 pub(crate) object_id:String,
 pub(crate) expected_version_etag:String,
 pub(crate) expected_parent_id:String,
 pub(crate) expected_stored_bytes:Option<u64>,
 /// Native recycle mutations are strictly leaf-only; recursive directory
 /// restore/purge can silently affect inherited descendants outside the group.
 pub(crate) leaf_only:bool,
 /// Non-zero proof that no racing descendant / conflicting sibling violates
 /// single-leaf scope. Mandatory for native restore and permanent delete.
 pub(crate) descendant_exclusion_proof:Option<[u8;32]>,
}
impl ConditionalObjectPrecondition{
 pub(crate) fn validate(&self,origin:RecycledGroupOrigin,action:HistoryGroupAction)->Result<()>{
  ensure!(valid_identity_token(&self.object_id,2048),"conditional precondition object_id invalid");
  validate_strong_conditional_etag(&self.expected_version_etag)?;
  ensure!(valid_identity_token(&self.expected_parent_id,2048)&&self.expected_parent_id!=self.object_id,
   "conditional precondition expected_parent_id invalid");
  if let Some(proof)=self.descendant_exclusion_proof{
   ensure!(proof!=[0;32],"descendant exclusion proof must be non-zero");
  }
  if origin==RecycledGroupOrigin::Native{
   ensure!(self.leaf_only,"native recycle mutation must be leaf-only; recursive folder mutation forbidden");
   if matches!(action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle){
    ensure!(self.descendant_exclusion_proof.is_some(),
     "native recycle restore/purge requires explicit parent/descendant exclusion proof");
   }
  }
  Ok(())
 }
}

/// Verified registered workspace owner + account + current selected root +
/// actual per-operation capability proof. Opaque, non-cloneable, and never
/// constructible from capability advertisements alone.
#[derive(Debug)]
pub(crate) struct VerifiedRecycleOwnerContext{
 scope:[u8;32],
 owner:[u8;32],
 account_id:String,
 selected_root_id:String,
 origin:RecycledGroupOrigin,
 qualified_operations:RecycleOperations,
 group_cap:QualifiedHistoryGroup,
 context_digest:[u8;32],
}
impl VerifiedRecycleOwnerContext{
 pub(crate) fn for_managed_owner(
  scope:[u8;32],owner:[u8;32],account_id:impl Into<String>,selected_root_id:impl Into<String>,
  owned_cap:&ScopedOwnedRecycleCapabilities,group_cap:QualifiedHistoryGroup,
 )->Result<Self>{
  let account_id=account_id.into();
  let selected_root_id=selected_root_id.into();
  ensure!(scope!=[0;32]&&owner!=[0;32],"verified recycle owner scope/owner absent");
  ensure!(valid_identity_token(&account_id,512)&&valid_identity_token(&selected_root_id,256),
   "verified recycle owner account/root invalid");
  ensure!(owned_cap.fully_qualified(scope),"managed recycle operations are not fully qualified for scope");
  group_cap.require(scope,GroupDeleteKind::Recycle)?;
  let context_digest=*blake3::hash(&serde_json::to_vec(&(
   "CS/verified-recycle-owner-ctx/v1",scope,owner,&account_id,&selected_root_id,
   RecycledGroupOrigin::Managed,owned_cap.operations,
  ))?).as_bytes();
  Ok(Self{
   scope,owner,account_id,selected_root_id,origin:RecycledGroupOrigin::Managed,
   qualified_operations:owned_cap.operations,group_cap,context_digest,
  })
 }
 /// Native recycle authority requires BOTH provider presence AND an actual
 /// scoped capability proof for the workspace. Advertisement-only descriptors
 /// (`actual_native == None` or `RecycleOpEvidence::Advertised`) are rejected.
 pub(crate) fn for_native_owner(
  scope:[u8;32],owner:[u8;32],account_id:impl Into<String>,selected_root_id:impl Into<String>,
  advertisement:RecycleAdvertisement,actual_native:Option<&ScopedRecycleCapabilities>,
  group_cap:QualifiedHistoryGroup,
 )->Result<Self>{
  let account_id=account_id.into();
  let selected_root_id=selected_root_id.into();
  ensure!(scope!=[0;32]&&owner!=[0;32],"verified native recycle owner scope/owner absent");
  ensure!(valid_identity_token(&account_id,512)&&valid_identity_token(&selected_root_id,256),
   "verified native recycle owner account/root invalid");
  let actual=actual_native.ok_or_else(||anyhow::anyhow!("advertised-only native recycle capability cannot authorize mutation"))?;
  ensure!(advertisement.native_presence==NativeRecyclePresence::Present
   &&actual.native_presence==NativeRecyclePresence::Present
   &&actual.scope==scope,"native recycle scoped capability missing or foreign");
  group_cap.require(scope,GroupDeleteKind::Recycle)?;
  let context_digest=*blake3::hash(&serde_json::to_vec(&(
   "CS/verified-recycle-owner-ctx/v1",scope,owner,&account_id,&selected_root_id,
   RecycledGroupOrigin::Native,actual.operations,
  ))?).as_bytes();
  Ok(Self{
   scope,owner,account_id,selected_root_id,origin:RecycledGroupOrigin::Native,
   qualified_operations:actual.operations,group_cap,context_digest,
  })
 }
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn account_id(&self)->&str{&self.account_id}
 pub(crate) fn selected_root_id(&self)->&str{&self.selected_root_id}
 pub(crate) fn origin(&self)->RecycledGroupOrigin{self.origin}
 pub(crate) fn qualified_operations(&self)->RecycleOperations{self.qualified_operations}
 pub(crate) fn group_cap(&self)->&QualifiedHistoryGroup{&self.group_cap}
 pub(crate) fn context_digest(&self)->[u8;32]{self.context_digest}
 /// Verify that the specific mutation operation is actually `Qualified`
 /// (never `Advertised`, `Unknown`, or `Unsupported`) and permitted by the
 /// workspace's `QualifiedHistoryGroup`.
 pub(crate) fn require_operation_qualified(&self,action:HistoryGroupAction)->Result<()>{
  let ops=self.qualified_operations;
  match action{
   HistoryGroupAction::Recycle=>{
    ensure!(ops.send==RecycleOpEvidence::Qualified,"recycle send operation is not qualified");
    self.group_cap.require(self.scope,GroupDeleteKind::Recycle)?;
   }
   HistoryGroupAction::Restore=>{
    ensure!(ops.restore==RecycleOpEvidence::Qualified,"recycle restore operation is not qualified");
    self.group_cap.require(self.scope,GroupDeleteKind::Recycle)?;
   }
   HistoryGroupAction::PurgeRecycle=>{
    ensure!(ops.permanent_delete==RecycleOpEvidence::Qualified&&ops.purge==RecycleOpEvidence::Qualified,
     "recycle permanent delete/purge operation is not qualified");
    self.group_cap.require(self.scope,GroupDeleteKind::Permanent)?;
   }
   HistoryGroupAction::PermanentDelete=>{
    ensure!(ops.permanent_delete==RecycleOpEvidence::Qualified,"permanent delete operation is not qualified");
    self.group_cap.require(self.scope,GroupDeleteKind::Permanent)?;
   }
   HistoryGroupAction::ReactivateHistory=>{
    ensure!(self.origin==RecycledGroupOrigin::Managed&&ops.restore==RecycleOpEvidence::Qualified,
     "native recycle origin strictly forbids second-tier history reactivation");
    self.group_cap.require(self.scope,GroupDeleteKind::Recycle)?;
   }
  }
  Ok(())
 }
}

/// Verified per-leaf native trash observation produced ONLY by
/// `AuthenticatedNativeTrashCensus::verify`. Rejects `DeletedFacetOnly`,
/// non-leaf directories, weak ETags, and broken/foreign ancestor chains.
#[derive(Debug,PartialEq,Eq)]
pub(crate) struct VerifiedNativeLeafObservation{
 root_id:String,
 object_id:String,
 object_version:String,
 parent_id:String,
 stored_bytes:Option<u64>,
 chain_digest:[u8;32],
}
impl VerifiedNativeLeafObservation{
 pub(crate) fn root_id(&self)->&str{&self.root_id}
 pub(crate) fn object_id(&self)->&str{&self.object_id}
 pub(crate) fn object_version(&self)->&str{&self.object_version}
 pub(crate) fn parent_id(&self)->&str{&self.parent_id}
 pub(crate) fn stored_bytes(&self)->Option<u64>{self.stored_bytes}
 pub(crate) fn chain_digest(&self)->[u8;32]{self.chain_digest}
}

/// Opaque, non-cloneable authenticated selected-root native trash census.
/// Replaces unauthenticated raw `Vec<UnqualifiedNativeTrashMember>` admission.
#[derive(Debug)]
pub(crate) struct AuthenticatedNativeTrashCensus{
 scope:[u8;32],
 owner:[u8;32],
 account_id:String,
 selected_root_id:String,
 sequence:u64,
 observation_digest:[u8;32],
 leaves:BTreeMap<String,VerifiedNativeLeafObservation>,
}
impl AuthenticatedNativeTrashCensus{
 pub(crate) fn verify(
  owner_ctx:&VerifiedRecycleOwnerContext,
  sequence:u64,
  census_complete:bool,
  observation_digest:[u8;32],
  observed:Vec<UnqualifiedNativeTrashMember>,
 )->Result<Self>{
  ensure!(owner_ctx.origin()==RecycledGroupOrigin::Native,"native trash census requires native owner context");
  ensure!(owner_ctx.qualified_operations().list==RecycleOpEvidence::Qualified,
   "native recycle list capability is advertised-only or unqualified");
  ensure!(census_complete&&sequence>0&&observation_digest!=[0;32],
   "native recycle census is incomplete or lacks observation digest");
  let root_id=owner_ctx.selected_root_id();
  let mut leaves=BTreeMap::new();
  for member in observed{
   ensure!(member.observation==NativeDeletionObservation::ProviderTrash,
    "DeletedFacetOnly observation cannot qualify a native recycle inventory or mutation");
   ensure!(member.root_id==root_id,"native recycle observed member outside selected root");
   ensure!(member.chain.len()>=2,"native recycle ancestor chain must include selected root and leaf");
   let root=&member.chain[0];
   ensure!(root.object_id==root_id&&root.directory&&!root.deleted_or_trashed,
    "native recycle ancestor chain does not start at live selected root");
   validate_strong_conditional_etag(&root.object_version)?;
   let mut seen_chain_ids=BTreeSet::new();
   ensure!(seen_chain_ids.insert(root.object_id.as_str()),"duplicate root in ancestor chain");
   for ancestor in &member.chain[1..member.chain.len()-1]{
    ensure!(ancestor.directory&&valid_identity_token(&ancestor.object_id,2048)&&!ancestor.object_version.is_empty(),
     "native recycle interior ancestor must be a valid directory");
    ensure!(seen_chain_ids.insert(ancestor.object_id.as_str()),"cyclic native recycle ancestor chain");
   }
   let leaf=member.chain.last().expect("chain len >= 2");
   ensure!(leaf.deleted_or_trashed&&!leaf.directory&&valid_identity_token(&leaf.object_id,2048),
    "native recycle leaf must be a positively trashed non-directory file");
   validate_strong_conditional_etag(&leaf.object_version)?;
   ensure!(seen_chain_ids.insert(leaf.object_id.as_str()),"native recycle leaf aliases ancestor");
   if let Some(explicit_id)=&member.first_explicit_trash_id{
    ensure!(member.chain.iter().any(|seg|&seg.object_id==explicit_id&&seg.deleted_or_trashed),
     "native recycle first_explicit_trash_id does not match any trashed segment in chain");
   }
   let parent=&member.chain[member.chain.len()-2];
   let chain_sig:Vec<(&str,&str,bool,bool)>=member.chain.iter()
    .map(|s|(s.object_id.as_str(),s.object_version.as_str(),s.directory,s.deleted_or_trashed))
    .collect();
   let chain_digest=*blake3::hash(&serde_json::to_vec(&(
    "CS/native-trash-leaf-chain/v1",owner_ctx.scope(),owner_ctx.owner(),owner_ctx.account_id(),
    root_id,&chain_sig,member.first_explicit_trash_id.as_deref(),member.stored_bytes,
   ))?).as_bytes();
   let verified=VerifiedNativeLeafObservation{
    root_id:root_id.into(),
    object_id:leaf.object_id.clone(),
    object_version:leaf.object_version.clone(),
    parent_id:parent.object_id.clone(),
    stored_bytes:member.stored_bytes,
    chain_digest,
   };
   ensure!(leaves.insert(leaf.object_id.clone(),verified).is_none(),"duplicate native recycle observed object ID");
  }
  Ok(Self{
   scope:owner_ctx.scope(),
   owner:owner_ctx.owner(),
   account_id:owner_ctx.account_id().into(),
   selected_root_id:root_id.into(),
   sequence,
   observation_digest,
   leaves,
  })
 }
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn account_id(&self)->&str{&self.account_id}
 pub(crate) fn selected_root_id(&self)->&str{&self.selected_root_id}
 pub(crate) fn observation_digest(&self)->[u8;32]{self.observation_digest}
}

/// Opaque, non-cloneable explicit irreversible purge confirmation bound to
/// a verified owner context, selection, preview digest, and non-zero user
/// confirmation nonce. Replaces raw `bool` irreversible confirmation in
/// permit-gated mutation paths.
#[derive(Debug)]
pub(crate) struct IrreversiblePurgeApproval{
 scope:[u8;32],
 owner:[u8;32],
 origin:RecycledGroupOrigin,
 selection:RecyclePurgeSelection,
 preview:RecyclePurgePreview,
 confirmation_nonce:[u8;32],
 approval_digest:[u8;32],
}
impl IrreversiblePurgeApproval{
 pub(crate) fn from_verified_preview(
  owner_ctx:&VerifiedRecycleOwnerContext,
  selection:RecyclePurgeSelection,
  preview:RecyclePurgePreview,
  confirmation_nonce:[u8;32],
 )->Result<Self>{
  owner_ctx.require_operation_qualified(HistoryGroupAction::PurgeRecycle)?;
  ensure!(confirmation_nonce!=[0;32]&&preview.digest.len()==64,"irreversible purge confirmation nonce or preview digest invalid");
  let approval_digest=*blake3::hash(&serde_json::to_vec(&(
   "CS/irreversible-recycle-purge-approval/v1",owner_ctx.scope(),owner_ctx.owner(),
   owner_ctx.origin(),&selection,&preview,confirmation_nonce,
  ))?).as_bytes();
  Ok(Self{
   scope:owner_ctx.scope(),owner:owner_ctx.owner(),origin:owner_ctx.origin(),
   selection,preview,confirmation_nonce,approval_digest,
  })
 }
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn origin(&self)->RecycledGroupOrigin{self.origin}
 pub(crate) fn selection(&self)->&RecyclePurgeSelection{&self.selection}
 pub(crate) fn preview(&self)->&RecyclePurgePreview{&self.preview}
 pub(crate) fn approval_digest(&self)->[u8;32]{self.approval_digest}
 pub(crate) fn require_matches(&self,owner_ctx:&VerifiedRecycleOwnerContext,inventory:&RecycleGroupInventory)->Result<Vec<RecycledGroupRecord>>{
  ensure!(self.scope==owner_ctx.scope()&&self.owner==owner_ctx.owner()&&self.origin==owner_ctx.origin(),
   "irreversible purge approval owner/origin differs");
  ensure!(self.confirmation_nonce!=[0;32],"irreversible purge confirmation nonce absent");
  let fresh=inventory.purge_preview(&self.selection)?;
  ensure!(fresh==self.preview,"recycle purge preview drifted since confirmation");
  inventory.confirmed_purge(&self.selection,&self.preview,true)
 }
}

/// Result of full-batch preflight before arming ANY group or dispatching ANY
/// remote mutation. Explicitly marks `non_transactional_per_object_only = true`
/// so callers never claim batch-wide atomicity across non-transactional providers.
#[derive(Debug)]
pub(crate) struct VerifiedBatchPreflight{
 scope:[u8;32],
 owner:[u8;32],
 origin:RecycledGroupOrigin,
 action:HistoryGroupAction,
 batch_digest:[u8;32],
 non_transactional_per_object_only:bool,
}
impl VerifiedBatchPreflight{
 pub(crate) fn batch_digest(&self)->[u8;32]{self.batch_digest}
 pub(crate) fn non_transactional_per_object_only(&self)->bool{self.non_transactional_per_object_only}
 pub(crate) fn require_binding(&self,owner_ctx:&VerifiedRecycleOwnerContext,action:HistoryGroupAction)->Result<()>{
  ensure!(self.scope==owner_ctx.scope()&&self.owner==owner_ctx.owner()&&self.origin==owner_ctx.origin()
   &&self.action==action&&self.batch_digest!=[0;32]&&self.non_transactional_per_object_only,
   "batch preflight binding differs");
  Ok(())
 }
}

/// Opaque, non-cloneable proof that an `ArmedUnknown` unknown-commit fence
/// row has ALREADY been durably persisted into shared `state.db` before any
/// `RecycleMutationPermit` is minted or any remote mutation is dispatched.
#[derive(Debug)]
pub(crate) struct DurableFenceArmProof{
 fence_id:[u8;32],
 scope:[u8;32],
 owner:[u8;32],
 group_op:String,
 ordinal:usize,
 action:HistoryGroupAction,
}
impl DurableFenceArmProof{
 pub(crate) fn from_persisted_fence_row(
  fence_id:[u8;32],scope:[u8;32],owner:[u8;32],group_op:String,ordinal:usize,action:HistoryGroupAction,
 )->Result<Self>{
  ensure!(fence_id!=[0;32]&&scope!=[0;32]&&owner!=[0;32]&&group_op.len()==32,"invalid durable fence arm proof");
  Ok(Self{fence_id,scope,owner,group_op,ordinal,action})
 }
 pub(crate) fn fence_id(&self)->[u8;32]{self.fence_id}
}

/// Compute the deterministic BLAKE3 fence identifier binding a single recycle
/// member mutation to its verified owner, account, selected root, prior origin,
/// group receipt, conditional precondition, preflight digest, and lifetime.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_recycle_fence_id(
 scope:[u8;32],owner:[u8;32],account_id:&str,selected_root_id:&str,prior_origin:RecycledGroupOrigin,
 group_op:&str,ordinal:usize,action:HistoryGroupAction,locator:&str,
 precondition:&ConditionalObjectPrecondition,preflight_digest:[u8;32],issued_at_ms:u64,expires_at_ms:u64,
)->Result<[u8;32]>{
 Ok(*blake3::hash(&serde_json::to_vec(&(
  "CS/recycle-mutation-permit-fence/v1",scope,owner,account_id,selected_root_id,
  prior_origin,group_op,ordinal,action,locator,precondition,preflight_digest,issued_at_ms,expires_at_ms,
 ))?).as_bytes())
}

/// Payload released ONCE when consuming a `RecycleMutationPermit` by value.
/// Non-cloneable so a consumed permit can never be replayed.
pub(crate) struct ConsumedRecycleMutation{
 fence_id:[u8;32],
 prior_origin:RecycledGroupOrigin,
 locator:String,
 precondition:ConditionalObjectPrecondition,
 ticket:ArmedHistoryGroupMember,
}
impl ConsumedRecycleMutation{
 pub(crate) fn fence_id(&self)->[u8;32]{self.fence_id}
 pub(crate) fn prior_origin(&self)->RecycledGroupOrigin{self.prior_origin}
 pub(crate) fn locator(&self)->&str{&self.locator}
 pub(crate) fn precondition(&self)->&ConditionalObjectPrecondition{&self.precondition}
 pub(crate) fn ticket_ref(&self)->&ArmedHistoryGroupMember{&self.ticket}
 pub(crate) fn into_ticket(self)->ArmedHistoryGroupMember{self.ticket}
}

/// Opaque, non-cloneable, single-use recycle mutation permit.
/// Issued ONLY from:
/// - verified registered workspace owner + account + current selected root (`VerifiedRecycleOwnerContext`),
/// - pinned prior origin & durable group receipt (`RecycledGroupRecord`),
/// - committed one-use member arm CAS (`ArmedHistoryGroupMember`),
/// - per-object strong ETag + parent/leaf precondition (`ConditionalObjectPrecondition`),
/// - verified native leaf observation (for `RecycledGroupOrigin::Native`, rejecting `DeletedFacetOnly`),
/// - durable `ArmedUnknown` unknown-commit fence already persisted in `state.db` (`DurableFenceArmProof`).
///
/// Consumed by value (`consume_for_dispatch(self, ...)`); cannot be cloned,
/// copied, defaulted, serialized, or reused after expiry or drift.
pub(crate) struct RecycleMutationPermit{
 fence_id:[u8;32],
 scope:[u8;32],
 owner:[u8;32],
 account_id:String,
 selected_root_id:String,
 prior_origin:RecycledGroupOrigin,
 group_op:String,
 ordinal:usize,
 action:HistoryGroupAction,
 locator:String,
 precondition:ConditionalObjectPrecondition,
 preflight_digest:[u8;32],
 issued_at_ms:u64,
 expires_at_ms:u64,
 ticket:ArmedHistoryGroupMember,
}
impl RecycleMutationPermit{
 pub(crate) const MAX_PERMIT_TTL_MS:u64=600_000;

 #[allow(clippy::too_many_arguments)]
 pub(crate) fn mint(
  owner_ctx:&VerifiedRecycleOwnerContext,
  record:&RecycledGroupRecord,
  ticket:ArmedHistoryGroupMember,
  precondition:ConditionalObjectPrecondition,
  native_leaf_proof:Option<&VerifiedNativeLeafObservation>,
  preflight_digest:[u8;32],
  issued_at_ms:u64,
  ttl_ms:u64,
  fence_proof:DurableFenceArmProof,
 )->Result<Self>{
  ensure!(preflight_digest!=[0;32],"recycle mutation permit requires non-zero preflight digest");
  ensure!((1..=Self::MAX_PERMIT_TTL_MS).contains(&ttl_ms),"recycle mutation permit TTL out of range");
  let expires_at_ms=issued_at_ms.checked_add(ttl_ms).ok_or_else(||anyhow::anyhow!("permit expiry overflow"))?;
  ensure!(expires_at_ms<=i64::MAX as u64,"permit expiry exceeds SQLite integer bound");

  let action=ticket.action();
  ensure!(matches!(action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle),
   "recycle group mutation permit requires Restore or PurgeRecycle action");
  owner_ctx.require_operation_qualified(action)?;

  // Bind strictly to registered workspace owner + prior origin + durable group receipt.
  ensure!(record.plan.scope==owner_ctx.scope()&&record.plan.owner==owner_ctx.owner(),
   "foreign group scope/owner cannot mint recycle mutation permit");
  ensure!(record.origin==owner_ctx.origin(),
   "recycle mutation permit origin differs from group's pinned prior origin");
  ensure!(ticket.scope()==owner_ctx.scope()&&ticket.owner()==owner_ctx.owner()&&ticket.op()==record.group_op,
   "armed ticket scope/owner/group differs from verified owner context");
  let expected_managed=record.origin==RecycledGroupOrigin::Managed;
  ensure!(ticket.owned_trash().is_some()==expected_managed,
   "armed ticket trash origin differs from group's pinned prior origin");

  let ordinal=ticket.ordinal();
  let member=record.plan.members.get(ordinal).ok_or_else(||anyhow::anyhow!("group member ordinal out of bounds"))?;
  let receipt=record.receipts.get(ordinal).ok_or_else(||anyhow::anyhow!("group receipt ordinal out of bounds"))?;
  ensure!(ticket.member()==member,"armed ticket member differs from durable group receipt");
  let HistoryGroupLocation::Recycled{locator,object_id,object_version}=&receipt.location else{
   anyhow::bail!("durable recycled group receipt location absent");
  };
  ensure!(ticket.source_id()==object_id&&ticket.source_version()==object_version&&ticket.recycle_locator()==Some(locator.as_str()),
   "armed ticket source identity/locator differs from durable group receipt");

  precondition.validate(record.origin,action)?;
  ensure!(precondition.object_id==*object_id&&precondition.expected_version_etag==*object_version,
   "conditional precondition drifted from durable group receipt");
  let expected_bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
  ensure!(expected_bytes.is_none_or(|n|precondition.expected_stored_bytes==Some(n)),
   "conditional precondition stored_bytes differs from durable group receipt");

  match record.origin{
   RecycledGroupOrigin::Managed=>{
    let expected_path=own_member_path(&record.group_op,member)?;
    ensure!(locator==&expected_path,"managed recycle permit locator differs from exact member path");
   }
   RecycledGroupOrigin::Native=>{
    forbid_account_wide_empty_trash_locator(locator)?;
    let leaf=native_leaf_proof.ok_or_else(||anyhow::anyhow!("native recycle permit requires verified ProviderTrash leaf observation"))?;
    ensure!(leaf.root_id()==owner_ctx.selected_root_id()
     &&leaf.object_id()==object_id
     &&leaf.object_version()==object_version
     &&leaf.parent_id()==precondition.expected_parent_id
     &&expected_bytes.is_none_or(|n|leaf.stored_bytes()==Some(n)),
     "native recycle leaf observation differs from selected root, parent, or durable receipt");
   }
  }

  let fence_id=compute_recycle_fence_id(
   owner_ctx.scope(),owner_ctx.owner(),owner_ctx.account_id(),owner_ctx.selected_root_id(),
   record.origin,&record.group_op,ordinal,action,locator,&precondition,preflight_digest,
   issued_at_ms,expires_at_ms,
  )?;
  ensure!(fence_proof.fence_id==fence_id
   &&fence_proof.scope==owner_ctx.scope()
   &&fence_proof.owner==owner_ctx.owner()
   &&fence_proof.group_op==record.group_op
   &&fence_proof.ordinal==ordinal
   &&fence_proof.action==action,
   "durable unknown-commit fence proof does not match recycle mutation permit");

  Ok(Self{
   fence_id,
   scope:owner_ctx.scope(),
   owner:owner_ctx.owner(),
   account_id:owner_ctx.account_id().into(),
   selected_root_id:owner_ctx.selected_root_id().into(),
   prior_origin:record.origin,
   group_op:record.group_op.clone(),
   ordinal,
   action,
   locator:locator.clone(),
   precondition,
   preflight_digest,
   issued_at_ms,
   expires_at_ms,
   ticket,
  })
 }

 pub(crate) fn fence_id(&self)->[u8;32]{self.fence_id}
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn account_id(&self)->&str{&self.account_id}
 pub(crate) fn selected_root_id(&self)->&str{&self.selected_root_id}
 pub(crate) fn prior_origin(&self)->RecycledGroupOrigin{self.prior_origin}
 pub(crate) fn group_op(&self)->&str{&self.group_op}
 pub(crate) fn ordinal(&self)->usize{self.ordinal}
 pub(crate) fn action(&self)->HistoryGroupAction{self.action}
 pub(crate) fn precondition(&self)->&ConditionalObjectPrecondition{&self.precondition}
 pub(crate) fn issued_at_ms(&self)->u64{self.issued_at_ms}
 pub(crate) fn expires_at_ms(&self)->u64{self.expires_at_ms}
 pub(crate) fn ticket_ref(&self)->&ArmedHistoryGroupMember{&self.ticket}

 /// Consume this single-use permit by value immediately before provider
 /// dispatch. Refuses expired, clock-regressed, foreign, or drifted bindings.
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn consume_for_dispatch(
  self,
  expected_scope:[u8;32],
  expected_owner:[u8;32],
  expected_account_id:&str,
  expected_root_id:&str,
  expected_origin:RecycledGroupOrigin,
  expected_group_op:&str,
  expected_parent_id:&str,
  now_ms:u64,
 )->Result<ConsumedRecycleMutation>{
  ensure!(self.scope==expected_scope&&self.owner==expected_owner,
   "recycle mutation permit foreign workspace scope or owner");
  ensure!(self.account_id==expected_account_id,"recycle mutation permit foreign account");
  ensure!(self.selected_root_id==expected_root_id,"recycle mutation permit selected root drifted");
  ensure!(self.prior_origin==expected_origin,"recycle mutation permit prior origin drifted");
  ensure!(self.group_op==expected_group_op,"recycle mutation permit foreign group");
  ensure!(self.precondition.expected_parent_id==expected_parent_id,
   "recycle mutation permit parent precondition drifted");
  ensure!(now_ms>=self.issued_at_ms,"recycle mutation permit clock regressed");
  ensure!(now_ms<=self.expires_at_ms,"recycle mutation permit expired");
  self.precondition.validate(self.prior_origin,self.action)?;
  if self.prior_origin==RecycledGroupOrigin::Native{
   forbid_account_wide_empty_trash_locator(&self.locator)?;
  }
  let recomputed=compute_recycle_fence_id(
   self.scope,self.owner,&self.account_id,&self.selected_root_id,self.prior_origin,
   &self.group_op,self.ordinal,self.action,&self.locator,&self.precondition,
   self.preflight_digest,self.issued_at_ms,self.expires_at_ms,
  )?;
  ensure!(recomputed==self.fence_id,"recycle mutation permit digest integrity drifted");
  Ok(ConsumedRecycleMutation{
   fence_id:self.fence_id,
   prior_origin:self.prior_origin,
   locator:self.locator,
   precondition:self.precondition,
   ticket:self.ticket,
  })
 }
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

/// Full-batch preflight checking EVERY selected group and EVERY member's
/// per-object conditional metadata & parent/descendant preconditions BEFORE
/// arming any group or dispatching any provider mutation. Never claims
/// batch-wide atomicity across non-transactional providers.
pub(crate) fn preflight_recycle_mutation_batch(
 owner_ctx:&VerifiedRecycleOwnerContext,
 action:HistoryGroupAction,
 records:&[RecycledGroupRecord],
 preconditions:&BTreeMap<(String,usize),ConditionalObjectPrecondition>,
 native_leaves:Option<&BTreeMap<String,VerifiedNativeLeafObservation>>,
)->Result<VerifiedBatchPreflight>{
 ensure!(matches!(action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle),
  "batch recycle preflight supports Restore or PurgeRecycle only");
 owner_ctx.require_operation_qualified(action)?;
 ensure!(!records.is_empty(),"recycle mutation batch must select at least one group");
 preflight_recycle_purge_batch(owner_ctx.origin(),records)?;
 let mut seen_groups=BTreeSet::new();
 let mut seen_logicals=BTreeSet::new();
 let mut seen_objects=BTreeSet::new();
 let mut seen_locators=BTreeSet::new();
 let mut digest_entries=Vec::new();
 for record in records{
  ensure!(record.plan.scope==owner_ctx.scope()&&record.plan.owner==owner_ctx.owner()
   &&record.origin==owner_ctx.origin(),
   "batch recycle group belongs to foreign owner, scope, or origin");
  ensure!(seen_groups.insert(record.group_op.as_str())&&seen_logicals.insert(record.plan.logical_id),
   "duplicate group_op or logical_id in recycle batch");
  for(ordinal,(member,receipt))in record.plan.members.iter().zip(&record.receipts).enumerate(){
   let HistoryGroupLocation::Recycled{locator,object_id,object_version}=&receipt.location else{
    anyhow::bail!("exact recycle receipt missing");
   };
   ensure!(seen_objects.insert(object_id.as_str())&&seen_locators.insert(locator.as_str()),
    "aliased object_id or locator across recycle batch");
   let pre=preconditions.get(&(record.group_op.clone(),ordinal))
    .ok_or_else(||anyhow::anyhow!("missing per-object conditional precondition for recycle batch member"))?;
   pre.validate(owner_ctx.origin(),action)?;
   ensure!(pre.object_id==*object_id&&pre.expected_version_etag==*object_version,
    "per-object conditional metadata drifted from durable group receipt");
   let expected_bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
   ensure!(expected_bytes.is_none_or(|n|pre.expected_stored_bytes==Some(n)),
    "per-object conditional stored_bytes drifted from durable group receipt");
   if owner_ctx.origin()==RecycledGroupOrigin::Native{
    let leaves=native_leaves.ok_or_else(||anyhow::anyhow!("native batch preflight requires verified native leaf census"))?;
    let leaf=leaves.get(object_id).ok_or_else(||anyhow::anyhow!("native batch member absent from verified ProviderTrash census"))?;
    ensure!(leaf.root_id()==owner_ctx.selected_root_id()
     &&leaf.object_version()==object_version
     &&leaf.parent_id()==pre.expected_parent_id
     &&expected_bytes.is_none_or(|n|leaf.stored_bytes()==Some(n)),
     "native batch leaf observation differs from root, parent, or durable receipt");
   }
   digest_entries.push((record.group_op.as_str(),ordinal,object_id.as_str(),object_version.as_str(),pre.expected_parent_id.as_str(),locator.as_str()));
  }
 }
 let batch_digest=*blake3::hash(&serde_json::to_vec(&(
  "CS/recycle-batch-preflight/v1",owner_ctx.context_digest(),action,&digest_entries,
 ))?).as_bytes();
 Ok(VerifiedBatchPreflight{
  scope:owner_ctx.scope(),
  owner:owner_ctx.owner(),
  origin:owner_ctx.origin(),
  action,
  batch_digest,
  non_transactional_per_object_only:true,
 })
}

pub(crate) fn native_group_leaf_plan(ticket:&ArmedHistoryGroupMember)->Result<NativeRecycleLeafPlan>{
 ensure!(ticket.owned_trash().is_none(),"CS-owned trash origin cannot use native recycle leaf plan");
 ensure!(!ticket.source_id().is_empty(),"native recycle leaf requires exact source ID");
 validate_strong_conditional_etag(ticket.source_version())?;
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

/// Derive a native leaf action plan strictly from a single-use consumed
/// `RecycleMutationPermit`.
pub(crate) fn native_group_leaf_plan_from_consumed(consumed:&ConsumedRecycleMutation)->Result<NativeRecycleLeafPlan>{
 ensure!(consumed.prior_origin()==RecycledGroupOrigin::Native,"consumed permit is not native recycle origin");
 let plan=native_group_leaf_plan(consumed.ticket_ref())?;
 match &plan{
  NativeRecycleLeafPlan::Restore{source_id,source_version,locator,..}
  |NativeRecycleLeafPlan::PermanentDelete{source_id,source_version,locator}=>{
   ensure!(source_id==&consumed.precondition().object_id
    &&source_version==&consumed.precondition().expected_version_etag
    &&locator==consumed.locator(),
    "native leaf plan drifted from consumed recycle mutation permit");
  }
  NativeRecycleLeafPlan::Trash{..}=>anyhow::bail!("unexpected Trash action in recycle follow-up permit"),
 }
 Ok(plan)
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

/// Opaque, non-cloneable physical pack GC authorization. Issued ONLY when
/// `PackedReferenceClosure` proves zero active references across all buckets
/// AND caller supplies an actual `QualifiedPermanentDelete` + non-zero
/// complete reachability census digest (never a raw `bool`).
#[derive(Debug)]
pub(crate) struct PackedPhysicalGcAuthorization{
 scope:[u8;32],
 reachability_digest:[u8;32],
}
impl PackedPhysicalGcAuthorization{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn reachability_digest(&self)->[u8;32]{self.reachability_digest}
}

/// Reference closure guard for CS-owned Data Packing. Physical pack GC is
/// strictly blocked while ANY live, history, trash, unknown/pending, or
/// retained-generation reference exists, and never routes a pack into a
/// provider native recycle bin or authorizes GC via a raw boolean.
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
 /// Physical pack GC requires a verified `QualifiedPermanentDelete` for the
 /// exact scope, a non-zero complete reachability census digest, and zero
 /// active references across all five reference buckets.
 pub(crate) fn authorize_physical_pack_gc(
  self,
  scope:[u8;32],
  permanent_delete:&QualifiedPermanentDelete,
  complete_reachability_digest:[u8;32],
 )->Result<PackedPhysicalGcAuthorization>{
  permanent_delete.require_scope(scope)?;
  ensure!(complete_reachability_digest!=[0;32],"physical pack GC requires complete reachability digest");
  ensure!(self.total_active_refs()==0,"physical pack GC blocked: active/history/trash/pending/retained references remain");
  Ok(PackedPhysicalGcAuthorization{scope,reachability_digest:complete_reachability_digest})
 }
}

/// Typed member storage classification replacing raw `is_packed_member: bool`.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum MemberStorageKind{
 Ordinary,
 PackedVerified{catalog_scope:[u8;32],member_ref_digest:[u8;32]},
}
impl MemberStorageKind{
 fn validate(self,scope:[u8;32])->Result<bool>{
  match self{
   Self::Ordinary=>Ok(false),
   Self::PackedVerified{catalog_scope,member_ref_digest}=>{
    ensure!(scope!=[0;32]&&catalog_scope==scope&&member_ref_digest!=[0;32],
     "packed member qualification requires matching workspace scope and non-zero reference digest");
    Ok(true)
   }
  }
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
/// - Policy switches NEVER auto-migrate existing recycled groups; old-origin
///   items remain permanently bound to their original `RecycledGroupOrigin`.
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
 pub member_kind:MemberStorageKind,
 pub account_wide_empty_trash_forbidden:bool,
}
impl RecycleCombinationPolicy{
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn evaluate(
  restic_family:bool,scope:[u8;32],native_ad:RecycleAdvertisement,
  actual_native:Option<ScopedRecycleCapabilities>,owned_cap:Option<ScopedOwnedRecycleCapabilities>,
  requested_strategy:RecycleStrategy,recycle_requested:Option<bool>,view:RecycleViewOrigin,
  history_status:HistoryStatus,delete_delay_seconds:u32,recent_delete_window_seconds:u32,
  member_kind:MemberStorageKind,
 )->Result<Self>{
  let is_packed_member=member_kind.validate(scope)?;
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
   member_kind,account_wide_empty_trash_forbidden:true,
  })
 }
 /// Packed members on native recycle route do NOT support history or recycle;
 /// they may only unlist their logical reference for qualified physical GC.
 pub(crate) fn allows_ordinary_group_recycle(&self)->bool{
  matches!(self.member_kind,MemberStorageKind::Ordinary)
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
 /// Policy switches never auto-migrate existing recycled items. Any existing
 /// group remains bound strictly to its original `record.origin`.
 pub(crate) fn origin_for_existing_group(&self,record:&RecycledGroupRecord)->RecycledGroupOrigin{
  record.origin
 }
 /// True when provider reports native recycle absent and default leaves CS-own OFF.
 pub(crate) fn is_non_native_default_off(&self)->bool{
  self.recycle_status.native_presence==NativeRecyclePresence::Absent
   &&self.recycle_status.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)
   &&self.recycle_status.route==RecycleRoute::ManagedOff
   &&self.recycle_status.effective_enabled==Some(false)
 }
}

/// Shared middle-layer native-origin census join. Consumes an opaque
/// `AuthenticatedNativeTrashCensus` (which already enforced `ProviderTrash`,
/// rejected `DeletedFacetOnly`, verified selected-root ancestor chains,
/// leaf-only non-directory constraint, and strong ETags) and joins it against
/// durable group receipts.
pub(crate) fn native_recycle_inventory_with_leaves(
 census:AuthenticatedNativeTrashCensus,
 records:Vec<RecycledGroupRecord>,
)->Result<(RecycleGroupInventory,BTreeMap<String,VerifiedNativeLeafObservation>)>{
 let scope=census.scope;
 let owner=census.owner;
 let sequence=census.sequence;
 let mut remaining=census.leaves;
 let mut matched=BTreeMap::new();
 for record in &records{
  ensure!(record.origin==RecycledGroupOrigin::Native&&record.receipts.len()==record.plan.members.len(),
   "native recycle group metadata differs");
  for(member,receipt)in record.plan.members.iter().zip(&record.receipts){
   let HistoryGroupLocation::Recycled{locator,object_id,object_version}=&receipt.location else{
    anyhow::bail!("native recycle member receipt is not recycled");
   };
   forbid_account_wide_empty_trash_locator(locator)?;
   validate_strong_conditional_etag(object_version)?;
   let leaf=remaining.remove(object_id).ok_or_else(||anyhow::anyhow!("native recycle observed member absent"))?;
   let expected_bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
   ensure!(leaf.object_version()==object_version&&expected_bytes.is_none_or(|n|leaf.stored_bytes()==Some(n)),
    "native recycle observed version or extent differs");
   matched.insert(object_id.clone(),leaf);
  }
 }
 ensure!(remaining.is_empty(),"unregistered native recycle member in selected scope");
 let inventory=RecycleGroupInventory::from_complete_observation(scope,owner,sequence,RecycledGroupOrigin::Native,records,true)?;
 Ok((inventory,matched))
}

pub(crate) fn native_recycle_inventory(
 census:AuthenticatedNativeTrashCensus,
 records:Vec<RecycledGroupRecord>,
)->Result<RecycleGroupInventory>{
 Ok(native_recycle_inventory_with_leaves(census,records)?.0)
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

