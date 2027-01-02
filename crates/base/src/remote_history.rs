//! Common remote-root history naming and capability decisions. No I/O or
//! permission to adopt a remote directory is implied by a path string.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use crate::storage_capability::NativeMoveAvailability;
use wps365_sdk::model::{valid_path,has_reserved_dot_segment};
pub const HISTORY_ROOT:&str=".cloudsync-history";
#[cfg(test)]
mod history_page_meter{
 use std::cell::Cell;
 #[derive(Clone,Copy,Debug,Default)]
 pub(super) struct Counts{pub digests:usize,pub serialized_bytes:usize,pub full_vec_bytes:usize,pub bounded_buffer_bytes:usize,pub visited:usize}
 thread_local!{static COUNTS:Cell<Counts>=Cell::new(Counts::default());}
 pub(super) fn reset(){COUNTS.with(|c|c.set(Counts::default()))}
 pub(super) fn read()->Counts{COUNTS.with(Cell::get)}
 pub(super) fn digest(bytes:usize,full_vec:usize,buffer:usize){COUNTS.with(|c|{let mut v=c.get();v.digests+=1;v.serialized_bytes+=bytes;v.full_vec_bytes=v.full_vec_bytes.max(full_vec);v.bounded_buffer_bytes=v.bounded_buffer_bytes.max(buffer);c.set(v)})}
 pub(super) fn visit(){COUNTS.with(|c|{let mut v=c.get();v.visited+=1;c.set(v)})}
}

/// A strategy is persisted independently of runtime enabled and retention.
/// Future strategies must explicitly define their own durable representation
/// and recovery; an unknown wire value must never fall back to move/archive.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum HistoryStrategy{#[default] MoveAndArchive}
impl HistoryStrategy{pub fn is_default(&self)->bool{*self==Self::MoveAndArchive}}

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ProviderHistory{Native,Unsupported,Unknown}
/// Exact provider version, not an inferred hash of path/size. Size may remain
/// absent on weak backends; such a row must not claim a reliable purge total.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[doc(hidden)] pub struct HistoryObjectReceipt{
 pub relative:String,pub object_id:String,pub object_version:String,pub stored_bytes:Option<u64>,
}
impl HistoryObjectReceipt{
 pub fn validate(&self)->Result<()>{
  ensure!(valid_path(&self.relative)&&!self.object_id.is_empty()&&self.object_id.len()<=1024
    &&!self.object_version.is_empty()&&self.object_version.len()<=2048,"invalid exact history object receipt");Ok(())
 }
}
/// Protocol advertisement only, not proof of selected-account retention or permission.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum NativeHistoryProtocol{Documented,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PermanentDeleteAvailability{NativeDocumentedUnqualified,Unsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct HistoryTransportAdvertisement{
 pub native_move:NativeMoveAvailability,
 pub permanent_delete:PermanentDeleteAvailability,
 pub native_history_protocol:NativeHistoryProtocol,
 pub workspace_native_history:ProviderHistory,
}
impl HistoryTransportAdvertisement{
 /// No extra network query or workspace-level qualification.
 #[inline]
 pub const fn documented_drive_api()->Self{
  Self{native_move:NativeMoveAvailability::Advertised,permanent_delete:PermanentDeleteAvailability::NativeDocumentedUnqualified,
    native_history_protocol:NativeHistoryProtocol::Documented,workspace_native_history:ProviderHistory::Unknown}
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum HistoryFamily{CloudSync,Restic}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum MoveEvidence{Qualified,AdvertisedOnly,Unsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum HistoryAvailability{NativeOptional,ResticSnapshots,Optional,MoveUnqualified,CapabilityUnknown}
/// Measurements are produced by an independently authorized scoped native
/// operation, not by a generic library rename advertisement. The adapter must
/// recheck exact source version, no-clobber destination, and live root at each
/// actual operation. No production adapter is qualified merely by this type.
#[derive(Clone,Copy,Debug)]
pub struct HistoryMoveObservation{
 pub scope:[u8;32],pub native_move_without_copy:bool,pub source_version_condition_seen:bool,
 pub occupied_target_refused:bool,pub stale_source_refused:bool,pub loser_source_preserved:bool,
 pub exact_source_removed_and_target_readback:bool,pub isolated_cleanup_verified:bool,
}
#[derive(Clone,Copy,Debug)]
pub struct QualifiedHistoryMove{scope:[u8;32]}
impl QualifiedHistoryMove{
 pub fn measured(observation:HistoryMoveObservation)->Result<Self>{
  ensure!(observation.scope!=[0;32]&&observation.native_move_without_copy&&observation.source_version_condition_seen
      &&observation.occupied_target_refused&&observation.stale_source_refused&&observation.loser_source_preserved
      &&observation.exact_source_removed_and_target_readback&&observation.isolated_cleanup_verified,
      "native history move not qualified");
  Ok(Self{scope:observation.scope})
 }
 pub fn require_scope(&self,scope:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&self.scope==scope,"history move capability scope changed");Ok(())}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryStatus{
 pub native_history:ProviderHistory,pub native_move:MoveEvidence,pub availability:HistoryAvailability,
 pub requested:bool,pub enabled:bool,pub max_versions:Option<u32>,pub history_strategy:HistoryStrategy,pub native_duplicate_confirmation_required:bool,
}
pub fn history_status(family:HistoryFamily,native_history:ProviderHistory,advertised:NativeMoveAvailability,
 scope:[u8;32],qualification:Option<&QualifiedHistoryMove>,requested:bool,max_versions:Option<u32>,native_duplicate_confirmed:bool)->HistoryStatus{
 let qualified=advertised==NativeMoveAvailability::Advertised&&qualification.is_some_and(|q|q.require_scope(scope).is_ok());
 let native_move=if qualified{MoveEvidence::Qualified}else{match advertised{
    NativeMoveAvailability::Advertised=>MoveEvidence::AdvertisedOnly,NativeMoveAvailability::Unsupported=>MoveEvidence::Unsupported,NativeMoveAvailability::Unknown=>MoveEvidence::Unknown}};
 let availability=match(family,native_history){
  (HistoryFamily::Restic,_)=>HistoryAvailability::ResticSnapshots,
  (_,ProviderHistory::Native) if qualified=>HistoryAvailability::NativeOptional,
  (_,ProviderHistory::Unknown)=>HistoryAvailability::CapabilityUnknown,
  (_,ProviderHistory::Unsupported) if qualified=>HistoryAvailability::Optional,
  _=>HistoryAvailability::MoveUnqualified,
 };
 let native_duplicate_confirmation_required=family==HistoryFamily::CloudSync&&native_history==ProviderHistory::Native;
 let enabled=requested&&max_versions.is_some_and(|v|v>0)
   &&matches!(availability,HistoryAvailability::Optional|HistoryAvailability::NativeOptional)
   &&(!native_duplicate_confirmation_required||native_duplicate_confirmed);
 HistoryStatus{native_history,native_move,availability,requested,enabled,max_versions,history_strategy:HistoryStrategy::MoveAndArchive,native_duplicate_confirmation_required}
}
/// Existing live-file operation choice. Never archive the current file on
/// Delete as if it were a Replace. A current deletion includes its verified
/// own CS history as one logical group; the provider must prove safe grouped
/// transitions. Standalone history GC bypasses ordinary recycle.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum CurrentFileAction{Replace,Delete}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum RecycleAvailability{EnabledQualified,DisabledOrUnsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum HistoryPresence{KnownNone,OwnedVersions,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum CurrentFileRoute{ArchiveThenReplace,OrdinaryReplace,ExistingRecycle,ExistingExplicitDelete,
 RecycleCurrentAndHistory,PermanentDeleteCurrentAndHistory,Hold}
pub fn route_current_file(action:CurrentFileAction,history_requested:bool,history_qualified:bool,recycle:RecycleAvailability,
 presence:HistoryPresence,group_qualified:bool)->CurrentFileRoute{
 match action{
  CurrentFileAction::Replace if history_requested&&history_qualified=>CurrentFileRoute::ArchiveThenReplace,
  CurrentFileAction::Replace if history_requested=>CurrentFileRoute::Hold,
  CurrentFileAction::Replace=>CurrentFileRoute::OrdinaryReplace,
  CurrentFileAction::Delete=>match(recycle,presence){
   (RecycleAvailability::EnabledQualified,HistoryPresence::KnownNone)=>CurrentFileRoute::ExistingRecycle,
   (RecycleAvailability::DisabledOrUnsupported,HistoryPresence::KnownNone)=>CurrentFileRoute::ExistingExplicitDelete,
   (RecycleAvailability::EnabledQualified,HistoryPresence::OwnedVersions) if group_qualified=>CurrentFileRoute::RecycleCurrentAndHistory,
   (RecycleAvailability::DisabledOrUnsupported,HistoryPresence::OwnedVersions) if group_qualified=>CurrentFileRoute::PermanentDeleteCurrentAndHistory,
   _=>CurrentFileRoute::Hold,
  }
 }
}
/// Existing ordinary path validation, additionally reject every internal
/// dot segment (including a case-alias of HISTORY_ROOT). Do not infer that
/// an existing reserved directory is owned or safe to hide/delete.
fn original_path(path:&str)->Result<()>{
 ensure!(valid_path(path)&&!has_reserved_dot_segment(path),"invalid/reserved history source path");
 ensure!(path.split('/').all(|s|s.encode_utf16().count()<=255),"history path component too long");Ok(())
}
/// Insert UTC Unix milliseconds before the final extension. Leading lone
/// dot (.env) is part of the basename, not an empty stem. No case conversion,
/// no re-encoding and no guessed identity from the formatted name.
pub fn archive_path(relative:&str,unix_ms:u64)->Result<String>{
 original_path(relative)?;
 ensure!(unix_ms<=i64::MAX as u64,"history Unix milliseconds out of range");
 let (parent,name)=relative.rsplit_once('/').unwrap_or(("",relative));
 let leaf=match name.rsplit_once('.'){
  Some((stem,ext)) if !stem.is_empty()&&!ext.is_empty()=>format!("{stem}.{unix_ms}.{ext}"),
  _=>format!("{name}.{unix_ms}"),
 };
 ensure!(leaf.encode_utf16().count()<=255,"history filename exceeds portable component extent");
 let suffix=if parent.is_empty(){leaf}else{format!("{parent}/{leaf}")};
 original_path(&suffix)?;
 let out=format!("{HISTORY_ROOT}/{suffix}");ensure!(valid_path(&out),"history destination extent");Ok(out)
}
/// One record from an independently verified CS-owned history census. IDs
/// are exact adapter receipts, never inferred from a filename. logical_id is
/// the existing owner-bound logical file identity, not a content hash.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchivedVersion{
 pub logical_id:[u8;32],pub original_relative:String,pub archive_relative:String,pub unix_ms:u64,
 pub object_id:String,pub object_version:String,pub stored_bytes:Option<u64>,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct HistoryInventory{
 scope:[u8;32],owner:[u8;32],sequence:u64,versions:Vec<ArchivedVersion>,
}
impl HistoryInventory{
 pub fn require_binding(&self,scope:[u8;32],owner:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&owner!=[0;32]&&self.scope==scope&&self.owner==owner,"history inventory owner/scope changed");Ok(())}
 /// Actual retained inventory heap extent, not the returned page's row count
 /// and not its serialized size. Includes spare Vec/String capacity.
 pub fn retained_metadata_extent(&self)->(usize,usize){
  let mut bytes=self.versions.capacity().saturating_mul(std::mem::size_of::<ArchivedVersion>());
  for v in &self.versions{
   for s in [&v.original_relative,&v.archive_relative,&v.object_id,&v.object_version]{bytes=bytes.saturating_add(s.capacity());}
  }
  (self.versions.len(),bytes)
 }
 /// Caller has actually verified owned marker+remote root, complete listing,
 /// state receipts and each object's current exact identity/version, with no
 /// unresolved pending mutation. Unknown is not a verified empty census.
 pub fn from_complete_observation(scope:[u8;32],owner:[u8;32],sequence:u64,mut versions:Vec<ArchivedVersion>,complete:bool)->Result<Self>{
  ensure!(complete&&scope!=[0;32]&&owner!=[0;32]&&sequence>0,"history census unqualified");
  let mut objects=std::collections::BTreeSet::new();let mut paths=std::collections::BTreeSet::new();let mut chronology=std::collections::BTreeSet::new();
  for v in &versions{
   ensure!(v.logical_id!=[0;32]&&v.archive_relative==archive_path(&v.original_relative,v.unix_ms)?,"history name/receipt differs");
   ensure!([&v.object_id,&v.object_version].iter().all(|s|!s.is_empty()&&s.len()<=2048&&!s.chars().any(char::is_control)),"history exact object/version missing");
   ensure!(objects.insert(v.object_id.as_str())&&paths.insert(v.archive_relative.to_lowercase())&&chronology.insert((v.logical_id,v.unix_ms)),"history duplicate object/path/time; HOLD");
  }
  versions.sort_by_key(|v|(v.logical_id,v.unix_ms));
  Ok(Self{scope,owner,sequence,versions})
 }
 /// Oldest-first per logical file, not a global file count. Independent of
 /// enabled state: a user may reduce retention while new capture is off.
 /// An actual permanent-delete authorization is still needed per record.
 pub fn excess_versions(&self,max_versions:u32)->Result<Vec<ArchivedVersion>>{
  ensure!(max_versions>0,"history maximum version count must be positive");
  let mut groups=std::collections::BTreeMap::<[u8;32],Vec<&ArchivedVersion>>::new();
  for v in &self.versions{groups.entry(v.logical_id).or_default().push(v);}
  Ok(groups.into_values().flat_map(|group|{
   let excess=group.len().saturating_sub(max_versions as usize);group.into_iter().take(excess).cloned()
  }).collect())
 }
 /// Lowering the limit is a separate preview, including zero deletions;
 /// count/bytes describe only the exact excess selected per logical file.
 /// Reconfirmation binds the new maximum plus the complete scope inventory,
 /// not merely count/size or a client-supplied list.
 pub fn retention_preview(&self,max_versions:u32)->Result<PurgePreview>{
  let selected=self.excess_versions(max_versions)?;
  let bytes=selected.iter().try_fold(0u64,|sum,v|sum.checked_add(v.stored_bytes?));
  let digest=blake3::hash(&serde_json::to_vec(&("CS/remote-history-retention/v1",self.scope,self.owner,self.sequence,max_versions,&self.versions,&selected))?).to_hex().to_string();
  Ok(PurgePreview{count:selected.len(),stored_bytes:bytes,digest})
 }
 pub fn confirmed_retention(&self,max_versions:u32,preview:&PurgePreview,irreversible_confirmed:bool)->Result<Vec<ArchivedVersion>>{
  let fresh=self.retention_preview(max_versions)?;
  ensure!(&fresh==preview&&(fresh.count==0||irreversible_confirmed),"history retention preview changed or irreversible removal not confirmed");
  self.excess_versions(max_versions)
 }
 /// Exact count, optional reliable bytes; digest binds whole immutable
 /// observation to a scope/owner/sequence. It is confirmation correlation,
 /// not a credential, permission or proof of permanent deletion.
 /// Preserve the exact existing canonical serialization domain and bytes,
 /// but never allocate a second full inventory-sized JSON buffer. This is
 /// deliberately fresh per observed inventory/request, with no cross-IPC
 /// cache or retained SQLite transaction.
 fn canonical_inventory_digest(&self)->Result<String>{
  use std::io::{Write,BufWriter};
  struct Sink{hasher:blake3::Hasher,#[cfg(test)] bytes:usize}
  impl Write for Sink{
   fn write(&mut self,bytes:&[u8])->std::io::Result<usize>{
    self.hasher.update(bytes);
    #[cfg(test)]{self.bytes=self.bytes.checked_add(bytes.len()).expect("history fixture canonical extent overflow");}
    Ok(bytes.len())
   }
   fn flush(&mut self)->std::io::Result<()>{Ok(())}
  }
  let mut out=BufWriter::with_capacity(64*1024,Sink{hasher:blake3::Hasher::new(),#[cfg(test)] bytes:0});
  serde_json::to_writer(&mut out,&("CS/remote-history-purge/v1",self.scope,self.owner,self.sequence,&self.versions))?;
  out.flush()?;
  #[cfg(test)] history_page_meter::digest(out.get_ref().bytes,0,out.capacity());
  Ok(out.get_ref().hasher.finalize().to_hex().to_string())
 }
 pub fn purge_preview(&self)->Result<PurgePreview>{
  let bytes=self.versions.iter().try_fold(0u64,|sum,v|sum.checked_add(v.stored_bytes?));
  let digest=self.canonical_inventory_digest()?;
  Ok(PurgePreview{count:self.versions.len(),stored_bytes:bytes,digest})
 }
 /// Recreate inventory from fresh live exact observations before accepting a
 /// purge; if anything changed the user must see a new preview. The returned
 /// records cannot themselves execute a physical delete.
 pub fn confirmed_purge(&self,preview:&PurgePreview,irreversible_confirmed:bool)->Result<Vec<ArchivedVersion>>{
  ensure!(irreversible_confirmed&&self.purge_preview()?==*preview,"history purge confirmation missing or inventory changed");
  Ok(self.versions.clone())
 }
}

/// A single bounded per-owner as-of browse snapshot. It owns only the already
/// complete inventory metadata; no file contents, authority handle or database
/// transaction survives the first page. Mutation/preview must re-observe fresh.
pub struct HistoryMetadataSnapshot{
 inventory:HistoryInventory,
 subject:String,
 digest:String,
 cursor_digest:String,
 observed_unix_ms:u64,
 deadline:std::time::Instant,
}
impl HistoryMetadataSnapshot{
 pub const MAX_RECORDS:usize=20_000;
 pub const MAX_METADATA_BYTES:usize=32*1024*1024;
 pub const TTL:std::time::Duration=std::time::Duration::from_secs(120);
 pub fn can_retain(inventory:&HistoryInventory)->bool{
  let(rows,bytes)=inventory.retained_metadata_extent();
  rows<=Self::MAX_RECORDS&&bytes<=Self::MAX_METADATA_BYTES
 }
 /// Extra owned strings in the immutable snapshot, excluding the inventory
 /// and inline object. The cache charges both independently.
 pub fn retained_identity_bytes(&self)->usize{
  self.subject.capacity().saturating_add(self.digest.capacity()).saturating_add(self.cursor_digest.capacity())
 }
 pub fn new(inventory:HistoryInventory,subject:&str,observed_unix_ms:u64,now:std::time::Instant)->Result<Self>{
  ensure!(subject.len()==64&&subject.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&subject.bytes().any(|b|b!=b'0')&&observed_unix_ms<=i64::MAX as u64,"history browse snapshot subject/time invalid");
  ensure!(Self::can_retain(&inventory),"history browse snapshot exceeds retained metadata bound");
  let digest=inventory.canonical_inventory_digest()?;
  let mut nonce=[0u8;32];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("history browse snapshot nonce: {e}"))?;
  ensure!(nonce!=[0;32],"history browse snapshot nonce invalid");
  let cursor_digest=blake3::hash(&serde_json::to_vec(&("CS/owned-history-browse-snapshot/v1",subject,nonce,&digest,inventory.scope,inventory.owner,inventory.sequence))?).to_hex().to_string();
  let deadline=now.checked_add(Self::TTL).context("history browse snapshot deadline overflow")?;
  Ok(Self{inventory,subject:subject.into(),digest,cursor_digest,observed_unix_ms,deadline})
 }
 pub fn observed_unix_ms(&self)->u64{self.observed_unix_ms}
 pub fn sequence(&self)->u64{self.inventory.sequence}
 pub fn remaining_ms(&self,now:std::time::Instant)->Option<u64>{
  (now<self.deadline).then(||self.deadline.duration_since(now).as_millis() as u64)
 }
 /// Cursor domain includes the random snapshot nonce, complete census digest,
 /// actual owner subject and exact query. Identical refreshed inventories do
 /// not revive old cursors, and an old page cannot authorize a mutation.
 pub fn page(&self,subject:&str,sequence:u64,logical:Option<[u8;32]>,cursor:Option<&str>,limit:u16,now:std::time::Instant)->Result<HistoryVersionPage>{
  ensure!(self.subject==subject&&sequence==self.inventory.sequence&&self.remaining_ms(now).is_some(),"history browse snapshot stale; refresh required");
  self.inventory.list_versions_with_digest(logical,cursor,limit,&self.digest,&self.cursor_digest)
 }
}

/// Oversized inventory fallback: only a small owner/cursor session is
/// retained. Each page requires a new actual complete census with the same
/// digest/sequence; the UI must disclose that this is a fresh read per page.
/// No old cursor survives refresh even when a fresh census is identical.
pub struct HistoryFreshBrowse{
 subject:String,digest:String,cursor_digest:String,sequence:u64,
 observed_unix_ms:u64,deadline:std::time::Instant,
}
impl HistoryFreshBrowse{
 pub const TTL:std::time::Duration=std::time::Duration::from_secs(600);
 pub fn begin(inventory:&HistoryInventory,subject:&str,observed_unix_ms:u64,logical:Option<[u8;32]>,limit:u16,now:std::time::Instant)->Result<(Self,HistoryVersionPage)>{
  ensure!(subject.len()==64&&subject.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&subject.bytes().any(|b|b!=b'0')&&observed_unix_ms<=i64::MAX as u64,"fresh history browse subject/time invalid");
  ensure!(!HistoryMetadataSnapshot::can_retain(inventory),"fresh per-page fallback requires oversized retained metadata");
  let digest=inventory.canonical_inventory_digest()?;
  let mut nonce=[0u8;32];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("fresh history browse nonce: {e}"))?;
  ensure!(nonce!=[0;32],"fresh history browse nonce invalid");
  let cursor_digest=blake3::hash(&serde_json::to_vec(&("CS/owned-history-fresh-browse/v1",subject,nonce,&digest,inventory.scope,inventory.owner,inventory.sequence))?).to_hex().to_string();
  let deadline=now.checked_add(Self::TTL).context("fresh history browse deadline overflow")?;
  let page=inventory.list_versions_with_digest(logical,None,limit,&digest,&cursor_digest)?;
  Ok((Self{subject:subject.into(),digest,cursor_digest,sequence:inventory.sequence,observed_unix_ms,deadline},page))
 }
 pub fn observed_unix_ms(&self)->u64{self.observed_unix_ms}
 pub fn remaining_ms(&self,now:std::time::Instant)->Option<u64>{(now<self.deadline).then(||self.deadline.duration_since(now).as_millis() as u64)}
 pub fn require_current(&self,subject:&str,sequence:u64,now:std::time::Instant)->Result<()>{
  ensure!(self.subject==subject&&sequence==self.sequence&&self.remaining_ms(now).is_some(),"fresh history browse stale; refresh required");Ok(())
 }
 pub fn page_fresh(&mut self,inventory:&HistoryInventory,subject:&str,logical:Option<[u8;32]>,cursor:&str,limit:u16,observed_unix_ms:u64,now:std::time::Instant)->Result<HistoryVersionPage>{
  ensure!(observed_unix_ms<=i64::MAX as u64,"fresh history browse timestamp invalid");
  self.require_current(subject,inventory.sequence,now)?;
  let digest=inventory.canonical_inventory_digest()?;
  ensure!(digest==self.digest,"fresh history browse inventory changed; refresh required");
  let page=inventory.list_versions_with_digest(logical,Some(cursor),limit,&self.digest,&self.cursor_digest)?;
  self.observed_unix_ms=observed_unix_ms;self.deadline=now.checked_add(Self::TTL).context("fresh history browse deadline overflow")?;
  Ok(page)
 }
}

/// Bounded display metadata only. The opaque token binds exact archived
/// object identity and version; it is NOT a raw content digest or read permit.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryVersionRow {
 pub logical_id:String,pub original_relative:String,pub unix_ms:u64,
 pub stored_bytes:Option<u64>,pub version_token:String,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryVersionPage {
 pub rows:Vec<HistoryVersionRow>,pub next_cursor:Option<String>,
 pub complete_owned_inventory:bool,
 pub inventory_digest:String,
}
impl HistoryInventory {
 // from_complete_observation sorts by (logical ID, timestamp) and
 // validates unique chronology, so exact filtered range and offset can be
 // selected without a linear scan of the preceding rows.
 fn logical_versions(&self,logical:Option<[u8;32]>)->&[ArchivedVersion]{
  let Some(id)=logical else{return &self.versions};
  let start=self.versions.partition_point(|v|{
   #[cfg(test)] history_page_meter::visit();
   v.logical_id<id
  });
  let end=start+self.versions[start..].partition_point(|v|{
   #[cfg(test)] history_page_meter::visit();
   v.logical_id==id
  });
  &self.versions[start..end]
 }
 fn version_row(&self,v:&ArchivedVersion)->Result<HistoryVersionRow>{
  let token=blake3::hash(&serde_json::to_vec(&("CS/owned-history-version/v1",self.scope,self.owner,v))?).to_hex().to_string();
  Ok(HistoryVersionRow{logical_id:blake3::Hash::from_bytes(v.logical_id).to_hex().to_string(),
   original_relative:v.original_relative.clone(),unix_ms:v.unix_ms,stored_bytes:v.stored_bytes,version_token:token})
 }
 fn page_cursor(&self,digest:&str,logical:Option<[u8;32]>,offset:usize)->Result<String>{
  let n=u64::try_from(offset)?;
  let seal=blake3::hash(&serde_json::to_vec(&("CS/owned-history-page/v1",self.scope,self.owner,digest,logical,n))?).to_hex().to_string();
  Ok(format!("{n}:{seal}"))
 }
 /// Only callable on a positively complete inventory. A changed census,
 /// filter, or scope invalidates pagination rather than skipping unseen rows.
 pub fn list_versions(&self,logical:Option<[u8;32]>,cursor:Option<&str>,limit:u16)->Result<HistoryVersionPage>{
  ensure!((1..=32).contains(&limit)&&logical!=Some([0;32]),"history page request invalid");
  let digest=self.canonical_inventory_digest()?;
  self.list_versions_with_digest(logical,cursor,limit,&digest,&digest)
 }
 fn list_versions_with_digest(&self,logical:Option<[u8;32]>,cursor:Option<&str>,limit:u16,digest:&str,cursor_digest:&str)->Result<HistoryVersionPage>{
  ensure!((1..=32).contains(&limit)&&logical!=Some([0;32]),"history page request invalid");
  let matched=self.logical_versions(logical);
  ensure!(logical.is_none()||!matched.is_empty(),"selected logical history not established by actual archive census");
  let offset=if let Some(c)=cursor{
   ensure!(c.len()<=85,"history cursor extent");
   let(n,_)=c.split_once(':').context("history cursor invalid")?;
   let n:usize=n.parse()?;
   ensure!(n>0&&self.page_cursor(cursor_digest,logical,n)?==c,"history cursor changed with inventory/filter");
   n
  }else{0};
  let mut rows=Vec::new();let mut bytes=0usize;let mut next_cursor=None;
  let remaining=matched.get(offset..).context("history cursor beyond complete inventory")?;
  for v in remaining{
   #[cfg(test)] history_page_meter::visit();
   let row=self.version_row(v)?;
   let extent=serde_json::to_vec(&row)?.len();
   // Leave ample room under the bounded owner IPC envelope, including JSON
   // escaping, revisions and presentation metadata. Never omit a large row.
   ensure!(extent<=256*1024,"one history row exceeds safe presentation extent");
   if rows.len()==usize::from(limit)||bytes.checked_add(extent).context("history page extent")?>512*1024{
    next_cursor=Some(self.page_cursor(cursor_digest,logical,offset.checked_add(rows.len()).context("history page offset")?)?);break;
   }
   bytes+=extent;rows.push(row);
  }
  Ok(HistoryVersionPage{rows,next_cursor,complete_owned_inventory:true,inventory_digest:digest.to_owned()})
 }
 /// Exact metadata preview of a previously listed version under the same
 /// logical file. Never follows a raw provider locator or reads payload.
 pub fn preview_version(&self,logical:[u8;32],version_token:&str)->Result<HistoryVersionRow>{
  ensure!(logical!=[0;32]&&version_token.len()==64&&version_token.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),"history version identity invalid");
  for v in self.logical_versions(Some(logical)){
   let row=self.version_row(v)?;if row.version_token==version_token{return Ok(row)}
  }
  anyhow::bail!("exact owned historical version no longer present")
 }
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgePreview{pub count:usize,pub stored_bytes:Option<u64>,pub digest:String}
/// Exact current file observation from a live provider, not a logical
/// filename guess. The stable logical ID is supplied independently by the
/// existing authenticated owner/index and is shared with historical records.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentFileVersion{
 pub logical_id:[u8;32],pub relative:String,pub object_id:String,pub object_version:String,pub stored_bytes:Option<u64>,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum GroupDeleteKind{Recycle,Permanent}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="role",content="version",rename_all="snake_case")]
pub enum HistoryGroupMember{Current(CurrentFileVersion),Archived(ArchivedVersion)}
impl HistoryGroupMember{
 pub fn relative(&self)->&str{match self{Self::Current(v)=>&v.relative,Self::Archived(v)=>&v.archive_relative}}
 pub fn object_id(&self)->&str{match self{Self::Current(v)=>&v.object_id,Self::Archived(v)=>&v.object_id}}
 pub fn object_version(&self)->&str{match self{Self::Current(v)=>&v.object_version,Self::Archived(v)=>&v.object_version}}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryDeleteGroup{
 pub scope:[u8;32],pub owner:[u8;32],pub logical_id:[u8;32],pub inventory_sequence:u64,
 pub kind:GroupDeleteKind,pub members:Vec<HistoryGroupMember>,
}
impl HistoryInventory{
 /// Only a freshly complete owned inventory can identify ALL CS versions of
 /// the exact logical file. Archived members first; current last, so an
 /// interrupted sequence cannot claim the current is trashed when history
 /// movement is unresolved. A durable group journal must arm each member.
 /// This is not an atomic provider operation or permission to execute.
 pub fn plan_current_delete_group(&self,current:CurrentFileVersion,kind:GroupDeleteKind)->Result<HistoryDeleteGroup>{
  original_path(&current.relative)?;
  ensure!(current.logical_id!=[0;32]&&[&current.object_id,&current.object_version].into_iter().all(|s|!s.is_empty()&&s.len()<=2048&&!s.chars().any(char::is_control)),"current file identity missing");
  let logical=current.logical_id;
  let mut members=Vec::new();
  for v in self.versions.iter().filter(|v|v.logical_id==logical){
   ensure!(v.object_id!=current.object_id,"current and archived object alias");
   members.push(HistoryGroupMember::Archived(v.clone()));
  }
  members.push(HistoryGroupMember::Current(current));
  Ok(HistoryDeleteGroup{scope:self.scope,owner:self.owner,logical_id:logical,inventory_sequence:self.sequence,kind,members})
 }
}
/// Independent provider group capability. The group is a durable sequence of
/// exact single-member operations, not a claim the backend is atomic. An
/// adapter without reliable full restore/purge capability cannot enable
/// grouped recycle simply from an advertised ordinary trash API.
#[derive(Clone,Copy,Debug)]
pub struct HistoryGroupObservation{
 pub scope:[u8;32],pub exact_member_id_version:bool,pub no_payload_copy:bool,
 pub native_recycle_no_clobber:bool,pub native_restore_no_clobber:bool,
 pub permanent_delete_exact:bool,pub exact_readbacks_and_negative_guards:bool,
}
#[derive(Clone,Copy,Debug)]
pub struct QualifiedHistoryGroup{scope:[u8;32],recycle:bool}
impl QualifiedHistoryGroup{
 pub fn measured(o:HistoryGroupObservation)->Result<Self>{
  ensure!(o.scope!=[0;32]&&o.exact_member_id_version&&o.no_payload_copy&&o.permanent_delete_exact&&o.exact_readbacks_and_negative_guards,"history group capability unqualified");
  Ok(Self{scope:o.scope,recycle:o.native_recycle_no_clobber&&o.native_restore_no_clobber})
 }
 pub fn require(&self,scope:[u8;32],kind:GroupDeleteKind)->Result<()>{
  ensure!(scope!=[0;32]&&scope==self.scope&&(kind==GroupDeleteKind::Permanent||self.recycle),"history group operation unqualified for scope");Ok(())
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum HistoryGroupAction{Recycle,PermanentDelete,Restore,PurgeRecycle,ReactivateHistory}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="location",rename_all="snake_case")]
pub enum HistoryGroupLocation{
 /// Provider-owned recycle receipt/opaque locator, never a guessed pathname.
 Recycled{locator:String,object_id:String,object_version:String},
 /// Actual original path restored without overwriting any new file.
 Restored{relative:String,object_id:String,object_version:String,stored_bytes:Option<u64>},
 /// Exact permanent absence, not recycle or ordinary delete acknowledgement.
 PermanentlyAbsent,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryGroupReceipt{
 pub action:HistoryGroupAction,pub source_id:String,pub source_version:String,
 pub location:HistoryGroupLocation,pub proof:[u8;32],
}
impl HistoryGroupReceipt{
 pub fn validate(&self,action:HistoryGroupAction,source_id:&str,source_version:&str,original:&HistoryGroupMember)->Result<()>{
  let valid=|s:&str|!s.is_empty()&&s.len()<=2048&&!s.chars().any(char::is_control);
  ensure!(self.action==action&&self.source_id==source_id&&self.source_version==source_version&&self.proof!=[0;32],"history group receipt predecessor differs");
  let expected_bytes=match original{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
  match(&self.location,action){
   (HistoryGroupLocation::Recycled{locator,object_id,object_version},HistoryGroupAction::Recycle)=>
      ensure!(valid(locator)&&valid(object_id)&&valid(object_version),"exact recycle locator/identity absent"),
   (HistoryGroupLocation::Restored{relative,object_id,object_version,stored_bytes},HistoryGroupAction::Restore)=>
      ensure!(relative==original.relative()&&valid(object_id)&&valid(object_version)&&expected_bytes.is_none_or(|n|*stored_bytes==Some(n)),"exact group restore differs"),
   (HistoryGroupLocation::PermanentlyAbsent,HistoryGroupAction::PermanentDelete|HistoryGroupAction::PurgeRecycle)=>{},
   _=>anyhow::bail!("history group receipt action/result differs"),
  };Ok(())
 }
}
/// Decision at actual reconciliation or immediately before a destructive
/// dispatch, never directly from a watcher event. Existing observer coalesces
/// remove/create; this retires the old logical ID only after a confirmed
/// remote removal, not after a transient editor rm/rewrite.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PriorCurrentState{Live,DeletionPendingUnknown,DeletionConfirmed}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ReobservedPath{Present,AbsentQualified,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ReappearanceDecision{ReplaceSameLogical,DeleteExistingGroup,CheckDurableRecentDelete,AlreadyDeleted,Hold}
pub fn reconcile_current_identity(prior:PriorCurrentState,local:ReobservedPath)->ReappearanceDecision{
 use PriorCurrentState::*;use ReappearanceDecision::*;
 match(prior,local){
  (Live,ReobservedPath::Present)=>ReplaceSameLogical,
  (Live,ReobservedPath::AbsentQualified)=>DeleteExistingGroup,
  (DeletionConfirmed,ReobservedPath::Present)=>CheckDurableRecentDelete,
  (DeletionConfirmed,ReobservedPath::AbsentQualified)=>AlreadyDeleted,
  _=>Hold,
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="choice",rename_all="snake_case")]
pub enum GroupRestoreChoice{Original,Alternate{relative:String,explicit_user_choice:bool}}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryGroupRestorePlan{
 pub scope:[u8;32],pub owner:[u8;32],pub logical_id:[u8;32],pub choice:GroupRestoreChoice,
 pub target_relatives:Vec<String>,
}
impl HistoryDeleteGroup{
 /// No automatic alternate name and no adoption of a same-name new file.
 /// Alternate restore retains historical logical ID, original member
 /// receipts, and milliseconds; archive names follow chosen new relative
 /// path, leaving the independent new/current names untouched.
 pub fn restore_plan(&self,choice:GroupRestoreChoice)->Result<HistoryGroupRestorePlan>{
  ensure!(self.kind==GroupDeleteKind::Recycle&&self.scope!=[0;32]&&self.owner!=[0;32]&&self.logical_id!=[0;32],"only exact recycled groups may restore");
  ensure!(matches!(self.members.last(),Some(HistoryGroupMember::Current(c)) if c.logical_id==self.logical_id),"group current identity differs");
  let alternate=match &choice{GroupRestoreChoice::Original=>None,
   GroupRestoreChoice::Alternate{relative,explicit_user_choice}=>{ensure!(*explicit_user_choice,"alternate restore needs explicit user choice");original_path(relative)?;Some(relative.as_str())}};
  let mut targets=Vec::new();let mut identities=std::collections::BTreeSet::new();
  for member in &self.members{
   let path=match(member,alternate){
    (HistoryGroupMember::Current(v),Some(path))=>{ensure!(v.logical_id==self.logical_id,"group current logical ID differs");path.to_owned()},
    (HistoryGroupMember::Current(v),None)=>{original_path(&v.relative)?;v.relative.clone()},
    (HistoryGroupMember::Archived(v),Some(path))=>{ensure!(v.logical_id==self.logical_id,"archive logical ID differs");archive_path(path,v.unix_ms)?},
    (HistoryGroupMember::Archived(v),None)=>{ensure!(v.logical_id==self.logical_id&&v.archive_relative==archive_path(&v.original_relative,v.unix_ms)?,"archive restore name/identity differs");v.archive_relative.clone()},
   };
   ensure!(identities.insert(path.to_lowercase()),"group restore destinations collide; HOLD");
   targets.push(path)
  }
  Ok(HistoryGroupRestorePlan{scope:self.scope,owner:self.owner,logical_id:self.logical_id,choice,target_relatives:targets})
 }
}
impl HistoryGroupReceipt{
 /// Same exact recycled predecessor and bytes, except the explicit durable
 /// alternative destination. This accepts no implicit provider auto-rename.
 pub fn validate_restore_to(&self,source_id:&str,source_version:&str,original:&HistoryGroupMember,target:&str)->Result<()>{
  if target==original.relative(){return self.validate(HistoryGroupAction::Restore,source_id,source_version,original)}
  ensure!(self.action==HistoryGroupAction::Restore&&self.source_id==source_id&&self.source_version==source_version&&self.proof!=[0;32],"alternate restore receipt predecessor differs");
  let bytes=match original{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
  match &self.location{HistoryGroupLocation::Restored{relative,object_id,object_version,stored_bytes}=>{
   ensure!(relative==target&&[object_id,object_version].into_iter().all(|s|!s.is_empty()&&s.len()<=2048&&!s.chars().any(char::is_control))&&bytes.is_none_or(|n|*stored_bytes==Some(n)),"alternate restore exact destination/readback differs");Ok(())
  },_=>anyhow::bail!("alternate restore receipt missing exact destination")}
 }
}
impl HistoryGroupReceipt{
 pub fn validate_reactivation_to(&self,source_id:&str,source_version:&str,original:&HistoryGroupMember,target:&str)->Result<()>{
  ensure!(self.action==HistoryGroupAction::ReactivateHistory,"reactivation action differs");
  let mut receipt=self.clone();receipt.action=HistoryGroupAction::Restore;
  receipt.validate_restore_to(source_id,source_version,original,target)
 }
}
pub const DEFAULT_RECENT_DELETE_WINDOW_SECONDS:u32=3600;
pub const MAX_RECENT_DELETE_WINDOW_SECONDS:u32=604800;
pub fn recent_window_ms(seconds:u32)->Result<u64>{ensure!((1..=MAX_RECENT_DELETE_WINDOW_SECONDS).contains(&seconds),"recent deletion window seconds out of range");Ok(u64::from(seconds)*1000)}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecentDeletedGroup{
 pub scope:[u8;32],pub owner:[u8;32],pub logical_id:[u8;32],pub original_relative:String,
 pub group_op:String,pub confirmed_unix_ms:u64,
}
fn valid_recent(v:&RecentDeletedGroup)->Result<()>{
 original_path(&v.original_relative)?;
 ensure!(v.scope!=[0;32]&&v.owner!=[0;32]&&v.logical_id!=[0;32]&&v.confirmed_unix_ms<=i64::MAX as u64
 &&v.group_op.len()==32&&v.group_op.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),"invalid recent deletion receipt");
 Ok(())
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum RecentDeleteDecision{NewLogical,Reactivate(RecentDeletedGroup),Hold}
/// Input MUST be a complete durable query for the same workspace+normalized
/// logical path, including unresolved state. The bounded SQLite query is the sole lookup; no in-memory cache.
pub fn decide_recent_delete(scope:[u8;32],owner:[u8;32],relative:&str,now_ms:u64,window_seconds:u32,
 history_enabled:bool,cs_owned_trash:bool,complete:bool,unresolved:bool,candidates:&[RecentDeletedGroup])->Result<RecentDeleteDecision>{
 original_path(relative)?;
 ensure!(scope!=[0;32]&&owner!=[0;32]&&now_ms<=i64::MAX as u64,"recent deletion query unqualified");
 let ttl_ms=recent_window_ms(window_seconds)?;
 if !complete||unresolved{return Ok(RecentDeleteDecision::Hold)}
 let mut eligible=Vec::new();
 for c in candidates{
  valid_recent(c)?;
  ensure!(c.scope==scope&&c.owner==owner&&c.original_relative.to_lowercase()==relative.to_lowercase(),"recent deletion receipt scope/path differs");
  if now_ms<c.confirmed_unix_ms{return Ok(RecentDeleteDecision::Hold)}
  if now_ms-c.confirmed_unix_ms<=ttl_ms{eligible.push(c)}
 }
 if !history_enabled||!cs_owned_trash{return Ok(RecentDeleteDecision::NewLogical)}
 Ok(match eligible.len(){0=>RecentDeleteDecision::NewLogical,1=>RecentDeleteDecision::Reactivate(eligible[0].clone()),_=>RecentDeleteDecision::Hold})
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReactivateHistoryPlan{
 pub scope:[u8;32],pub owner:[u8;32],pub logical_id:[u8;32],pub group_op:String,
 pub new_current_relative:String,pub new_archive_unix_ms:u64,pub target_relatives:Vec<String>,
}
impl HistoryDeleteGroup{
 /// The unique recent match must be a durable completed recycled group.
 /// Move older historical members back to the exact original history paths,
 /// move the former current version into a NEW history path, then permit new
 /// no-clobber publication under the retained logical ID. Actual transport
 /// verifies all targets and reserves timestamp; this is metadata only.
 pub fn plan_reactivate_history(&self,receipt:&RecentDeletedGroup,new_current_relative:&str,archive_unix_ms:u64)->Result<ReactivateHistoryPlan>{
  valid_recent(receipt)?;original_path(new_current_relative)?;
  ensure!(self.kind==GroupDeleteKind::Recycle&&self.scope==receipt.scope&&self.owner==receipt.owner&&self.logical_id==receipt.logical_id
   &&receipt.original_relative.to_lowercase()==new_current_relative.to_lowercase(),"recent group reactivation binding differs");
  let mut targets=Vec::new();let mut seen=std::collections::BTreeSet::new();
  let last=self.members.len().checked_sub(1).context("recent group current absent")?;
  for (i,m) in self.members.iter().enumerate(){
   let path=match m{
    HistoryGroupMember::Archived(v)=>{ensure!(i<last&&v.logical_id==self.logical_id&&v.archive_relative==archive_path(&v.original_relative,v.unix_ms)?&&archive_unix_ms>v.unix_ms,"reactivation old archive chronology");v.archive_relative.clone()},
    HistoryGroupMember::Current(v)=>{ensure!(i==last&&v.logical_id==self.logical_id&&v.relative.to_lowercase()==new_current_relative.to_lowercase()&&archive_unix_ms>=receipt.confirmed_unix_ms,"reactivation former current differs");archive_path(&v.relative,archive_unix_ms)?}
   };
   ensure!(seen.insert(path.to_lowercase()),"reactivation archive path collision");targets.push(path)
  }
  ensure!(matches!(self.members.last(),Some(HistoryGroupMember::Current(_))),"recent group current absent");
  Ok(ReactivateHistoryPlan{scope:self.scope,owner:self.owner,logical_id:self.logical_id,group_op:receipt.group_op.clone(),new_current_relative:new_current_relative.into(),new_archive_unix_ms:archive_unix_ms,target_relatives:targets})
 }
}
/// Separately qualified native movement from exact recycle locator into the
/// owned history target; ordinary restore alone may not provide this. No
/// provider fallback, full file copy or inferred by-name recovery.
#[derive(Clone,Copy,Debug)]
pub struct HistoryReactivationObservation{pub scope:[u8;32],pub exact_recycled_member_version:bool,pub native_no_copy:bool,pub target_no_clobber:bool,pub exact_readback:bool,pub negative_guard_verified:bool}
#[derive(Clone,Copy,Debug)]
pub struct QualifiedHistoryReactivation{scope:[u8;32]}
impl QualifiedHistoryReactivation{
 pub fn measured(o:HistoryReactivationObservation)->Result<Self>{
  ensure!(o.scope!=[0;32]&&o.exact_recycled_member_version&&o.native_no_copy&&o.target_no_clobber&&o.exact_readback&&o.negative_guard_verified,"history reactivation not qualified");Ok(Self{scope:o.scope})
 }
 pub fn require_scope(&self,scope:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&self.scope==scope,"history reactivation scope differs");Ok(())}
}
/// Separate permanent destruction qualification. A regular delete, recycle,
/// provider version deletion or successful HTTP response is not proof of
/// permanent destruction of this exact CS-owned archived object.
#[derive(Clone,Copy,Debug)]
pub struct PermanentDeleteObservation{
 pub scope:[u8;32],pub exact_object_version_condition_seen:bool,pub stale_version_refused:bool,
 pub irreversible_provider_primitive:bool,pub exact_absence_readback:bool,pub isolated_cleanup_verified:bool,
}
#[derive(Clone,Copy,Debug)]
pub struct QualifiedPermanentDelete{scope:[u8;32]}
impl QualifiedPermanentDelete{
 pub fn measured(o:PermanentDeleteObservation)->Result<Self>{
  ensure!(o.scope!=[0;32]&&o.exact_object_version_condition_seen&&o.stale_version_refused&&o.irreversible_provider_primitive&&o.exact_absence_readback&&o.isolated_cleanup_verified,"history permanent delete not qualified");
  Ok(Self{scope:o.scope})
 }
 pub fn require_scope(&self,scope:[u8;32])->Result<()>{ensure!(scope!=[0;32]&&self.scope==scope,"history permanent delete scope changed");Ok(())}
}
/// Only call following a definitive no-clobber conflict with the original
/// version proved still present and no dispatch effect. A generic timeout,
/// failed response, or listing absence is NOT such a receipt.
pub fn next_collision_timestamp(previous:u64,observed_now:u64,definite_no_move:bool)->Result<u64>{
 ensure!(definite_no_move,"history move outcome unknown; no collision retry");
 let next=previous.checked_add(1).context("history timestamp exhausted")?.max(observed_now);
 ensure!(next<=i64::MAX as u64,"history timestamp exhausted");Ok(next)
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn current_delete_includes_owned_history_even_when_capture_off(){
  use CurrentFileAction::*;use CurrentFileRoute::*;use RecycleAvailability::*;use HistoryPresence::{KnownNone,OwnedVersions};
  assert_eq!(route_current_file(Replace,true,true,EnabledQualified,OwnedVersions,false),ArchiveThenReplace);
  assert_eq!(route_current_file(Replace,true,false,EnabledQualified,OwnedVersions,true),Hold);
  assert_eq!(route_current_file(Replace,false,false,EnabledQualified,OwnedVersions,false),OrdinaryReplace);
  assert_eq!(route_current_file(Delete,false,false,EnabledQualified,KnownNone,false),ExistingRecycle);
  assert_eq!(route_current_file(Delete,false,false,DisabledOrUnsupported,KnownNone,false),ExistingExplicitDelete);
  assert_eq!(route_current_file(Delete,false,false,EnabledQualified,OwnedVersions,true),RecycleCurrentAndHistory);
  assert_eq!(route_current_file(Delete,false,false,DisabledOrUnsupported,OwnedVersions,true),PermanentDeleteCurrentAndHistory);
  assert_eq!(route_current_file(Delete,false,false,EnabledQualified,OwnedVersions,false),Hold);
  assert_eq!(route_current_file(Delete,false,false,Unknown,OwnedVersions,true),Hold);
  assert_eq!(route_current_file(Delete,false,false,EnabledQualified,HistoryPresence::Unknown,true),Hold);
 }
 #[test]fn history_plain_relative_names_and_timestamp_bounds()->Result<()>{
  assert_eq!(archive_path("Docs/report.tar.gz",1700000123456)?,".cloudsync-history/Docs/report.tar.1700000123456.gz");
  assert_eq!(archive_path("羊/结果.txt",1)?,".cloudsync-history/羊/结果.1.txt");
  assert_eq!(archive_path("README",1)?,".cloudsync-history/README.1");
  assert_eq!(serde_json::to_string(&HistoryStrategy::default())?,r#""move_and_archive""#);assert!(serde_json::from_str::<HistoryStrategy>(r#""future_delta""#).is_err());
  assert_eq!(archive_path(".env",1)?,".cloudsync-history/.env.1");
  assert_eq!(archive_path(".env.local",1)?,".cloudsync-history/.env.1.local");
  for v in ["", "/x", "x/../y", "x//y", r"a\b", "AUX.txt", "x/.CloudSync-History/y", ".cloudsync-history/x","x/y.","x/y "]{
   assert!(archive_path(v,1).is_err(),"{v}");
  }
  assert!(archive_path(&"a".repeat(255),1).is_err());assert!(archive_path("a",u64::MAX).is_err());
  assert_eq!(next_collision_timestamp(20,20,true)?,21);assert_eq!(next_collision_timestamp(20,30,true)?,30);
  assert!(next_collision_timestamp(20,30,false).is_err());assert!(next_collision_timestamp(i64::MAX as u64,0,true).is_err());Ok(())
 }
 #[test]fn max_per_file_and_confirmed_purge_preserve_other_roots_and_unknown()->Result<()>{
  fn item(logical_id:[u8;32],path:&str,t:u64,bytes:Option<u64>)->ArchivedVersion{
   ArchivedVersion{logical_id,original_relative:path.into(),archive_relative:archive_path(path,t).unwrap(),unix_ms:t,object_id:format!("{path}-{t}"),object_version:"v1".into(),stored_bytes:bytes}
  }
  let records=vec![item([1;32],"a.txt",1,Some(10)),item([1;32],"a.txt",3,Some(20)),item([1;32],"a.txt",2,Some(30)),item([2;32],"b",1,None)];
  let observed=HistoryInventory::from_complete_observation([3;32],[4;32],1,records.clone(),true)?;
  assert_eq!(observed.excess_versions(2)?.iter().map(|v|v.unix_ms).collect::<Vec<_>>(),vec![1]);
  assert_eq!(observed.excess_versions(1)?.iter().map(|v|v.unix_ms).collect::<Vec<_>>(),vec![1,2]);
  assert!(observed.excess_versions(0).is_err());
  let retention=observed.retention_preview(2)?;
  assert_eq!(retention.count,1);assert_eq!(retention.stored_bytes,Some(10));
  assert!(observed.confirmed_retention(2,&retention,false).is_err());
  assert_eq!(observed.confirmed_retention(2,&retention,true)?.len(),1);
  assert!(observed.confirmed_retention(1,&retention,true).is_err());
  let no_removal=observed.retention_preview(10)?;assert_eq!(no_removal.count,0);
  assert!(observed.confirmed_retention(10,&no_removal,false)?.is_empty());

  let preview=observed.purge_preview()?;assert_eq!(preview.count,4);assert_eq!(preview.stored_bytes,None);
  let current=CurrentFileVersion{logical_id:[1;32],relative:"moved.txt".into(),object_id:"current".into(),object_version:"v2".into(),stored_bytes:Some(99)};
  let group=observed.plan_current_delete_group(current.clone(),GroupDeleteKind::Recycle)?;
  let restore=group.restore_plan(GroupRestoreChoice::Alternate{relative:"another.txt".into(),explicit_user_choice:true})?;
  assert_eq!(restore.logical_id,[1;32]);assert_eq!(restore.target_relatives.last().map(String::as_str),Some("another.txt"));
  assert!(restore.target_relatives[0].starts_with(".cloudsync-history/another."));
  assert!(group.restore_plan(GroupRestoreChoice::Alternate{relative:"another.txt".into(),explicit_user_choice:false}).is_err());
  assert_eq!(reconcile_current_identity(PriorCurrentState::Live,ReobservedPath::Present),ReappearanceDecision::ReplaceSameLogical);
  assert_eq!(reconcile_current_identity(PriorCurrentState::DeletionPendingUnknown,ReobservedPath::Present),ReappearanceDecision::Hold);
  assert_eq!(reconcile_current_identity(PriorCurrentState::DeletionConfirmed,ReobservedPath::Present),ReappearanceDecision::CheckDurableRecentDelete);
  let receipt=RecentDeletedGroup{scope:[3;32],owner:[4;32],logical_id:[1;32],original_relative:"moved.txt".into(),group_op:"a".repeat(32),confirmed_unix_ms:100};
  let decision=|now,enabled,complete,pending,items:&[RecentDeletedGroup]|decide_recent_delete([3;32],[4;32],"Moved.TXT",now,DEFAULT_RECENT_DELETE_WINDOW_SECONDS,enabled,true,complete,pending,items);
  assert!(matches!(decision(101,true,true,false,&[receipt.clone()])?,RecentDeleteDecision::Reactivate(_)));
  assert_eq!(decision(3600101,true,true,false,&[receipt.clone()])?,RecentDeleteDecision::NewLogical);
  assert_eq!(decision(101,false,true,false,&[receipt.clone()])?,RecentDeleteDecision::NewLogical);
  assert_eq!(decision(101,true,false,false,&[])?,RecentDeleteDecision::Hold);
  assert_eq!(decision(101,true,true,true,&[receipt.clone()])?,RecentDeleteDecision::Hold);
  let other=RecentDeletedGroup{group_op:"b".repeat(32),..receipt.clone()};
  assert_eq!(decision(101,true,true,false,&[receipt.clone(),other])?,RecentDeleteDecision::Hold);
  let plan=group.plan_reactivate_history(&receipt,"Moved.TXT",102)?;
  assert_eq!(plan.logical_id,[1;32]);assert_eq!(plan.target_relatives.last().map(String::as_str),Some(".cloudsync-history/moved.102.txt"));
  assert_eq!(recent_window_ms(3600)?,3_600_000);assert!(recent_window_ms(0).is_err());

  assert_eq!(group.members.len(),4);assert!(matches!(group.members.last(),Some(HistoryGroupMember::Current(_))));
  assert!(group.members[..3].iter().all(|m|matches!(m,HistoryGroupMember::Archived(v) if v.logical_id==[1;32])));
  assert_eq!(observed.plan_current_delete_group(CurrentFileVersion{logical_id:[9;32],..current},GroupDeleteKind::Permanent)?.members.len(),1);

  assert!(observed.confirmed_purge(&preview,false).is_err());assert_eq!(observed.confirmed_purge(&preview,true)?.len(),4);
  let changed=HistoryInventory::from_complete_observation([3;32],[4;32],2,records.clone(),true)?;
  assert!(changed.confirmed_purge(&preview,true).is_err());
  assert!(HistoryInventory::from_complete_observation([5;32],[4;32],1,records.clone(),true)?.confirmed_purge(&preview,true).is_err());
  assert!(HistoryInventory::from_complete_observation([3;32],[4;32],1,records,false).is_err());
  let deletion=PermanentDeleteObservation{scope:[3;32],exact_object_version_condition_seen:true,stale_version_refused:true,irreversible_provider_primitive:false,exact_absence_readback:true,isolated_cleanup_verified:true};
  assert!(QualifiedPermanentDelete::measured(deletion).is_err());
  let qualified=QualifiedPermanentDelete::measured(PermanentDeleteObservation{irreversible_provider_primitive:true,..deletion})?;
  assert!(qualified.require_scope([3;32]).is_ok());assert!(qualified.require_scope([4;32]).is_err());Ok(())
 }
 #[test]fn native_and_restic_precede_optional_and_advertised_rename_is_not_safe()->Result<()>{
  let scope=[3;32];let proof=QualifiedHistoryMove::measured(HistoryMoveObservation{scope,native_move_without_copy:true,source_version_condition_seen:true,
   occupied_target_refused:true,stale_source_refused:true,loser_source_preserved:true,exact_source_removed_and_target_readback:true,isolated_cleanup_verified:true})?;
  let status=|family,native,scope,proof,requested|history_status(family,native,NativeMoveAvailability::Advertised,scope,proof,requested,Some(10),false);
  assert_eq!(status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,scope,None,true).availability,HistoryAvailability::MoveUnqualified);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Unknown,scope,Some(&proof),true).enabled);
  assert_eq!(status(HistoryFamily::CloudSync,ProviderHistory::Native,scope,Some(&proof),true).availability,HistoryAvailability::NativeOptional);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Native,scope,Some(&proof),true).enabled);
  assert!(history_status(HistoryFamily::CloudSync,ProviderHistory::Native,NativeMoveAvailability::Advertised,scope,Some(&proof),true,Some(10),true).enabled);
  assert!(!history_status(HistoryFamily::CloudSync,ProviderHistory::Native,NativeMoveAvailability::Advertised,scope,Some(&proof),true,None,true).enabled);

  assert_eq!(status(HistoryFamily::Restic,ProviderHistory::Unsupported,scope,Some(&proof),true).availability,HistoryAvailability::ResticSnapshots);
  assert!(status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,scope,Some(&proof),true).enabled);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,scope,Some(&proof),false).enabled);
  assert!(!status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,[4;32],Some(&proof),true).enabled);Ok(())
 }
}

#[cfg(test)]
mod owned_version_presentation_tests {
 use super::*;
 fn version(id:u8,name:&str,unix_ms:u64)->ArchivedVersion{
  ArchivedVersion{logical_id:[id;32],original_relative:name.into(),archive_relative:archive_path(name,unix_ms).unwrap(),unix_ms,
   object_id:format!("provider-id-{id}-{unix_ms}"),object_version:format!("opaque-generation-{id}-{unix_ms}"),stored_bytes:Some(10+unix_ms)}
 }
 #[test]
 fn exact_logical_version_metadata_complete_cursor_and_stale_reject(){
  let records=vec![version(2,"b.bin",2),version(1,"a.bin",1),version(1,"a.bin",3)];
  let a=HistoryInventory::from_complete_observation([4;32],[5;32],1,records.clone(),true).unwrap();
  let p=a.list_versions(None,None,1).unwrap();assert!(p.complete_owned_inventory);
  assert_eq!(p.rows[0].logical_id,blake3::Hash::from_bytes([1;32]).to_hex().to_string());
  assert_eq!(p.rows[0].stored_bytes,Some(11));
  let token=p.rows[0].version_token.clone();
  assert_eq!(a.preview_version([1;32],&token).unwrap(),p.rows[0]);
  assert!(a.preview_version([2;32],&token).is_err());
  assert!(!serde_json::to_string(&p).unwrap().contains("provider-id"));
  let cursor=p.next_cursor.as_deref().unwrap();
  assert_eq!(a.list_versions(None,Some(cursor),1).unwrap().rows[0].unix_ms,3);
  assert!(a.list_versions(Some([1;32]),Some(cursor),1).is_err());
  assert!(a.list_versions(Some([9;32]),None,1).is_err());
  assert!(a.list_versions(None,None,33).is_err());
  let changed=HistoryInventory::from_complete_observation([4;32],[5;32],2,records.clone(),true).unwrap();
  assert!(changed.list_versions(None,Some(cursor),1).is_err());
  assert_eq!(changed.preview_version([1;32],&token).unwrap(),p.rows[0]);
  let mut changed_record=records;changed_record[1].object_version="different actual generation".into();
  let changed=HistoryInventory::from_complete_observation([4;32],[5;32],3,changed_record,true).unwrap();
  assert!(changed.preview_version([1;32],&token).is_err());
  assert!(HistoryInventory::from_complete_observation([4;32],[5;32],1,vec![],false).is_err());
  let empty=HistoryInventory::from_complete_observation([4;32],[5;32],4,vec![],true).unwrap().list_versions(None,None,32).unwrap();
  assert!(empty.rows.is_empty()&&empty.next_cursor.is_none()&&empty.complete_owned_inventory);
 }
}

#[cfg(test)]
mod history_page_scale_fixture{
 use super::*;
 use std::{collections::BTreeSet,time::Instant};
 fn records()->Result<Vec<ArchivedVersion>>{records_of(500)}
 fn records_of(versions:u64)->Result<Vec<ArchivedVersion>>{
  let mut out=Vec::with_capacity(12*versions as usize);
  // 6000 archived versions within ONE wall-clock second, 12 distinct
  // logical files x 500 unique millisecond versions (per-file identity
  // collision remains invalid). Synthetic metadata only, no provider I/O.
  for i in 1..=12u8{
   let path=format!("file-{i:02}.bin");
   for ms in 0..versions{
    let unix_ms=1_700_000_000_000+ms;
    out.push(ArchivedVersion{logical_id:[i;32],original_relative:path.clone(),archive_relative:archive_path(&path,unix_ms)?,unix_ms,
     object_id:format!("fixture-object-{i:02}-{ms:03}"),object_version:format!("fixture-generation-{ms:03}"),stored_bytes:Some(ms+1)});
   }
  }
  out.reverse();Ok(out)
 }
 #[test]
 fn history_asof_6000_pages_digest_once_and_explicit_scope_stale()->Result<()>{
  use super::history_page_meter as meter;
  let raw=records()?;let exact:BTreeSet<_>=raw.iter().map(|v|(blake3::Hash::from_bytes(v.logical_id).to_hex().to_string(),v.unix_ms)).collect();
  let inventory=HistoryInventory::from_complete_observation([41;32],[42;32],6001,raw,true)?;
  let normal=inventory.list_versions(None,None,32)?;
  let subject=blake3::hash(b"fixture actual owner subject").to_hex().to_string();
  let foreign=blake3::hash(b"other owner").to_hex().to_string();
  let now=Instant::now();meter::reset();
  let snapshot=HistoryMetadataSnapshot::new(inventory.clone(),&subject,1_700_000_000_000,now)?;
  assert_eq!(meter::read().digests,1);
  let mut cursor=None;let mut seen=BTreeSet::new();let mut pages=0;let mut first_cursor=None;let start=Instant::now();
  loop{
   meter::reset();
   let page=snapshot.page(&subject,6001,None,cursor.as_deref(),32,now)?;
   let work=meter::read();assert_eq!(work.digests,0);assert!(work.visited<=33);
   assert_eq!(page.inventory_digest,normal.inventory_digest);
   if pages==0{assert_eq!(page.rows,normal.rows);first_cursor=page.next_cursor.clone();assert_ne!(first_cursor,normal.next_cursor);}
   for row in page.rows{assert!(seen.insert((row.logical_id,row.unix_ms)))}
   pages+=1;cursor=page.next_cursor;if cursor.is_none(){break}
  }
  assert_eq!(seen,exact);assert_eq!(pages,188);
  let cursor=first_cursor.as_deref().context("fixture snapshot first cursor")?;
  assert!(snapshot.page(&foreign,6001,None,Some(cursor),32,now).is_err());
  assert!(snapshot.page(&subject,6002,None,Some(cursor),32,now).is_err());
  assert!(snapshot.page(&subject,6001,Some([12;32]),Some(cursor),32,now).is_err());
  assert!(snapshot.page(&subject,6001,None,normal.next_cursor.as_deref(),32,now).is_err());
  assert!(snapshot.page(&subject,6001,None,Some(cursor),32,now+HistoryMetadataSnapshot::TTL).is_err());
  let refreshed=HistoryMetadataSnapshot::new(inventory,&subject,1_700_000_000_010,now)?;
  assert!(refreshed.page(&subject,6001,None,Some(cursor),32,now).is_err(),"same data refreshed cannot revive old cursor");
  let mut cursor=None;let mut selected=BTreeSet::new();
  loop{
   meter::reset();let page=refreshed.page(&subject,6001,Some([12;32]),cursor.as_deref(),32,now)?;
   assert_eq!(meter::read().digests,0);
   for row in page.rows{assert_eq!(row.logical_id,blake3::Hash::from_bytes([12;32]).to_hex().to_string());assert!(selected.insert(row.unix_ms))}
   cursor=page.next_cursor;if cursor.is_none(){break}
  }
  assert_eq!(selected.len(),500);
  println!("HISTORY-ASOF-PURE pages={pages} metadata_digest_once=1 page_digests=0 elapsed_ms={} (no native/provider census)",start.elapsed().as_millis());
  Ok(())
 }
 #[test]
 fn history_oversized_browse_retains_only_fresh_cursor_and_rechecks_digest()->Result<()>{
  use super::history_page_meter as meter;
  let raw=records()?;
  let mut oversized=Vec::with_capacity(HistoryMetadataSnapshot::MAX_METADATA_BYTES/std::mem::size_of::<ArchivedVersion>()+1);
  oversized.extend(raw.iter().cloned());
  let inventory=HistoryInventory::from_complete_observation([41;32],[42;32],6001,oversized,true)?;
  assert!(!HistoryMetadataSnapshot::can_retain(&inventory));
  let subject=blake3::hash(b"fresh fallback owner").to_hex().to_string();
  let now=Instant::now();meter::reset();
  let(mut session,first)=HistoryFreshBrowse::begin(&inventory,&subject,100,None,32,now)?;
  assert_eq!(meter::read().digests,1);
  let cursor=first.next_cursor.as_deref().context("fresh cursor missing")?;
  // Explicit fresh observation; the session itself retains no original rows.
  drop(inventory);
  let current=HistoryInventory::from_complete_observation([41;32],[42;32],6001,raw.clone(),true)?;
  meter::reset();let page=session.page_fresh(&current,&subject,None,cursor,32,101,now)?;
  assert_eq!(meter::read().digests,1);assert_eq!(page.inventory_digest,first.inventory_digest);
  assert_ne!(page.rows,first.rows);assert_eq!(session.observed_unix_ms(),101);
  let mut changed=raw;changed[0].object_version="actual changed version".into();
  let changed=HistoryInventory::from_complete_observation([41;32],[42;32],6001,changed,true)?;
  assert!(session.page_fresh(&changed,&subject,None,cursor,32,102,now).is_err());
  assert!(session.page_fresh(&current,&subject,Some([12;32]),cursor,32,102,now).is_err());
  assert!(session.require_current(&subject,6002,now).is_err());
  assert!(session.require_current(&subject,6001,now+HistoryFreshBrowse::TTL).is_err());
  // A refresh of an oversized observation cannot resurrect a prior cursor.
  let mut large=Vec::with_capacity(HistoryMetadataSnapshot::MAX_METADATA_BYTES/std::mem::size_of::<ArchivedVersion>()+1);
  large.extend(current.versions.iter().cloned());
  let fresh=HistoryInventory::from_complete_observation([41;32],[42;32],6001,large,true)?;
  let(mut refreshed,_)=HistoryFreshBrowse::begin(&fresh,&subject,103,None,32,now)?;
  assert!(refreshed.page_fresh(&current,&subject,None,cursor,32,103,now).is_err());
  Ok(())
 }
 #[test]
 fn history_streamed_canonical_digest_matches_previous_bytes_and_cursor()->Result<()>{
  let mut versions=records()?;
  // Object version is ordinary provider metadata, not a raw exposed token.
  // JSON escaping/UTF-8 must remain identical to canonical to_vec.
  versions[0].object_version="rev-\"-\\-历史".into();
  let inventory=HistoryInventory::from_complete_observation([41;32],[42;32],6001,versions,true)?;
  let old=blake3::hash(&serde_json::to_vec(&("CS/remote-history-purge/v1",inventory.scope,inventory.owner,inventory.sequence,&inventory.versions))?).to_hex().to_string();
  assert_eq!(inventory.purge_preview()?.digest,old);assert_eq!(inventory.canonical_inventory_digest()?,old);
  let first=inventory.list_versions(None,None,32)?;
  assert_eq!(first.next_cursor.as_deref(),Some(inventory.page_cursor(&old,None,32)?.as_str()));
  Ok(())
 }
 #[test]
 fn history_1500_same_second_pagination_exactness_and_work_profile()->Result<()>{
  // Every page digests the whole list, which is still several times larger than
  // the 64 KiB buffer.
  let raw=records_of(125)?;let inventory=HistoryInventory::from_complete_observation([41;32],[42;32],6001,raw.clone(),true)?;
  use super::history_page_meter as meter;
  let exact:BTreeSet<_>=raw.iter().map(|v|(blake3::Hash::from_bytes(v.logical_id).to_hex().to_string(),v.unix_ms)).collect();
  let now=Instant::now();let mut cursor=None;let mut seen=BTreeSet::new();let mut page_count=0usize;
  let mut late_cursor=None;let mut first_stats=None;let mut late_stats=None;let mut largest_reply=0usize;
  loop{
   if page_count==46{late_cursor=cursor.clone()}
   meter::reset();let page=inventory.list_versions(None,cursor.as_deref(),32)?;let stats=meter::read();
   if page_count==0{first_stats=Some(stats)}if page_count==46{late_stats=Some(stats)}
   largest_reply=largest_reply.max(serde_json::to_vec(&page)?.len());assert!(page.complete_owned_inventory);
   for row in page.rows{assert!(seen.insert((row.logical_id,row.unix_ms)),"duplicate page member")}
   page_count+=1;cursor=page.next_cursor;if cursor.is_none(){break}
  }
  assert_eq!(seen,exact);assert_eq!(page_count,47);assert!(largest_reply<1024*1024);
  let first=first_stats.context("first page stats")?;let late=late_stats.context("late page stats")?;
  assert_eq!(first.digests,1);assert_eq!(late.digests,1);
  assert_eq!(first.full_vec_bytes,0);assert_eq!(late.full_vec_bytes,0);
  assert!(first.bounded_buffer_bytes<=64*1024&&late.bounded_buffer_bytes<=64*1024);
  assert!(first.serialized_bytes>4*64*1024);assert_eq!(first.serialized_bytes,late.serialized_bytes);
  assert!(first.visited<=33&&late.visited<=33);
  let elapsed=now.elapsed();
  let mut cursor=None;let mut selected=BTreeSet::new();let mut selected_first=None;let mut selected_late=None;
  loop{
   meter::reset();let page=inventory.list_versions(Some([12;32]),cursor.as_deref(),32)?;
   if selected_first.is_none(){selected_first=Some(meter::read())}selected_late=Some(meter::read());
   for row in page.rows{assert_eq!(row.logical_id,blake3::Hash::from_bytes([12;32]).to_hex().to_string());assert!(selected.insert(row.unix_ms))}
   cursor=page.next_cursor;if cursor.is_none(){break}
  }
  assert_eq!(selected,(1_700_000_000_000..1_700_000_000_125).collect::<BTreeSet<_>>());
  assert!(selected_first.context("filtered first stats")?.visited<=64);
  assert!(selected_late.context("filtered late stats")?.visited<=64);
  // Exact byte domain and old cursor tokens must remain unchanged.
  let canonical=serde_json::to_vec(&("CS/remote-history-purge/v1",inventory.scope,inventory.owner,inventory.sequence,&inventory.versions))?;
  let old_digest=blake3::hash(&canonical).to_hex().to_string();
  assert_eq!(inventory.canonical_inventory_digest()?,old_digest);
  assert_eq!(inventory.purge_preview()?.digest,old_digest);
  assert_eq!(first.serialized_bytes,canonical.len());
  assert_eq!(inventory.page_cursor(&old_digest,None,46*32)?,late_cursor.as_ref().unwrap().as_str());

  let late_cursor=late_cursor.context("late cursor")?;
  let mut changed=raw.clone();changed[0].object_version="same sequence but changed object generation".into();
  let changed=HistoryInventory::from_complete_observation([41;32],[42;32],6001,changed,true)?;
  assert!(changed.list_versions(None,Some(&late_cursor),32).is_err());
  assert!(inventory.list_versions(Some([12;32]),Some(&late_cursor),32).is_err());
  let other=HistoryInventory::from_complete_observation([41;32],[43;32],6001,raw,true)?;
  assert!(other.list_versions(None,Some(&late_cursor),32).is_err());
  eprintln!("history-page streamed count=1500 pages={page_count} elapsed_ms={} largest_reply={largest_reply} first={first:?} late={late:?} logical_first={selected_first:?} logical_late={selected_late:?} provider_requests=0 (pure metadata fixture)",elapsed.as_millis());
  Ok(())
 }
 #[test]
 fn retained_metadata_extent_charges_spare_vec_and_string_capacity()->Result<()>{
  let mut rows=Vec::with_capacity(64);
  let mut oid=String::with_capacity(4096);
  oid.push_str("obj-1");
  let mut ver=String::with_capacity(2048);
  ver.push_str("v-1");
  rows.push(ArchivedVersion{
   logical_id:[7;32],original_relative:"doc.bin".into(),
   archive_relative:archive_path("doc.bin",1_700_000_000_000)?,
   unix_ms:1_700_000_000_000,object_id:oid,object_version:ver,stored_bytes:Some(12),
  });
  let inv=HistoryInventory::from_complete_observation([41;32],[42;32],1,rows,true)?;
  let (count,bytes)=inv.retained_metadata_extent();
  assert_eq!(count,1);
  assert!(bytes>=64*std::mem::size_of::<ArchivedVersion>()+4096+2048);
  assert!(HistoryMetadataSnapshot::can_retain(&inv));
  Ok(())
 }
}
