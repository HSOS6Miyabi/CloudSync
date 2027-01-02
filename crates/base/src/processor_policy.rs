//! Per-file and recursive-directory desired preprocessing policy.
//! This module does not perform actual cloud object operations or grant access.
//! The persisted policy controls future processing; existing remote objects retain their actual format.
use std::{collections::{BTreeMap,BTreeSet},fs,io::{self,Read,Write},path::PathBuf};
use serde::{Serialize,Deserialize};
use wps365_sdk::transform::{CompressModeV2,WriteLevels,valid_compression_level};
use crate::{allow_roots::Binding,model::{valid_path,sync_dir}};
#[cfg(test)]
#[path="processor_interaction_tests.rs"]
mod interaction_matrix_tests;
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]pub enum Compression{Off,Gzip,Zstd}
impl Compression {
 #[doc(hidden)] pub fn mode(self)->CompressModeV2 {
  match self{Self::Off=>CompressModeV2::Off,Self::Gzip=>CompressModeV2::Gzip,Self::Zstd=>CompressModeV2::Zstd}
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]pub enum NameMode{Plain,StandardBase32,StandardBase64}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Effective{pub content_crypt:bool,pub name:NameMode,pub compress:Compression,pub pack:bool,pub self_preview:bool}
impl Default for Effective{fn default()->Self{Self{content_crypt:false,name:NameMode::Plain,compress:Compression::Off,pack:false,self_preview:false}}}
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Patch{pub content_crypt:Option<bool>,pub name:Option<NameMode>,pub compress:Option<Compression>,pub pack:Option<bool>,pub self_preview:Option<bool>}
impl Patch{fn apply(self,e:&mut Effective){if let Some(v)=self.content_crypt{e.content_crypt=v}if let Some(v)=self.name{e.name=v}if let Some(v)=self.compress{e.compress=v}if let Some(v)=self.pack{e.pack=v}if let Some(v)=self.self_preview{e.self_preview=v}}}
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]pub enum Kind{Directory,File}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule{pub kind:Kind,pub path:String,pub patch:Patch}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(try_from="PolicyWire")]
pub struct Policy{binding:Binding,revision:u64,default:Effective,rules:Vec<Rule>,
 #[serde(default,skip_serializing_if="history_off")]
 history_enabled:bool,
 #[serde(default,skip_serializing_if="Option::is_none")]
 history_max_versions:Option<u32>,
 #[serde(default,skip_serializing_if="crate::remote_history::HistoryStrategy::is_default")]
 history_strategy:crate::remote_history::HistoryStrategy,
 #[serde(default="default_recent_delete_seconds",skip_serializing_if="recent_delete_seconds_default")]
 history_recent_delete_seconds:u32,
 #[serde(default,skip_serializing_if="Option::is_none")]
 recycle_enabled:Option<bool>,
 #[serde(default,skip_serializing_if="crate::remote_recycle::RecycleStrategy::is_default")]
 recycle_strategy:crate::remote_recycle::RecycleStrategy,
 #[serde(default,skip_serializing_if="crate::remote_recycle::RecycleRetention::is_empty")]
 recycle_retention:crate::remote_recycle::RecycleRetention,
 #[serde(default="default_recycle_delete_delay_seconds",skip_serializing_if="recycle_delete_delay_default")]
 recycle_delete_delay_seconds:u32,

 #[serde(default, skip_serializing_if="WriteLevels::is_empty")]
 #[doc(hidden)] pub levels:WriteLevels,
 // Direct route revisions since this one have changed encoder strength only.
 #[serde(default, skip_serializing_if="Option::is_none")]
 #[doc(hidden)] pub level_only_since:Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyWire{binding:Binding,revision:u64,default:Effective,rules:Vec<Rule>,#[serde(default)]history_enabled:bool,#[serde(default)]history_max_versions:Option<u32>,#[serde(default)]history_strategy:crate::remote_history::HistoryStrategy,#[serde(default="default_recent_delete_seconds")]history_recent_delete_seconds:u32,#[serde(default)]recycle_enabled:Option<bool>,#[serde(default)]recycle_strategy:crate::remote_recycle::RecycleStrategy,#[serde(default)]recycle_retention:crate::remote_recycle::RecycleRetention,#[serde(default="default_recycle_delete_delay_seconds")]recycle_delete_delay_seconds:u32,#[serde(default)]levels:WriteLevels,#[serde(default)]level_only_since:Option<u64>}
impl TryFrom<PolicyWire> for Policy{type Error=Error;fn try_from(v:PolicyWire)->Result<Self>{Self{binding:v.binding,revision:v.revision,default:v.default,rules:v.rules,history_enabled:v.history_enabled,history_max_versions:v.history_max_versions,history_strategy:v.history_strategy,history_recent_delete_seconds:v.history_recent_delete_seconds,recycle_enabled:v.recycle_enabled,recycle_strategy:v.recycle_strategy,recycle_retention:v.recycle_retention,recycle_delete_delay_seconds:v.recycle_delete_delay_seconds,levels:v.levels,level_only_since:v.level_only_since}.checked()}}
#[derive(Debug,PartialEq,Eq)]pub enum Error{Invalid,WrongRoot,Conflict,MissingKey,Unsupported,Corrupt,Io(io::ErrorKind)}
impl From<io::Error> for Error {fn from(e:io::Error)->Self{if e.kind()==io::ErrorKind::AlreadyExists{Self::Conflict}else{Self::Io(e.kind())}}}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"{self:?}")}}
impl std::error::Error for Error{}
pub type Result<T>=std::result::Result<T,Error>;
fn history_off(enabled:&bool)->bool{!*enabled}
fn default_recent_delete_seconds()->u32{crate::remote_history::DEFAULT_RECENT_DELETE_WINDOW_SECONDS}
fn recent_delete_seconds_default(v:&u32)->bool{*v==default_recent_delete_seconds()}
fn default_recycle_delete_delay_seconds()->u32{crate::remote_recycle::DEFAULT_RECYCLE_DELETE_DELAY_SECONDS}
fn recycle_delete_delay_default(v:&u32)->bool{*v==default_recycle_delete_delay_seconds()}
fn normalize(p:&str)->Result<String>{if !valid_path(p){return Err(Error::Invalid)}let v=p.to_lowercase();if !valid_path(&v){return Err(Error::Invalid)}Ok(v)}
fn below(root:&str,p:&str)->bool{root==p||p.strip_prefix(root).is_some_and(|r|r.starts_with('/'))}
impl Rule {
 /// Inputs must already be normalized with the policy's existing logical path rules.
 /// A directory rule applies to itself and descendants, never a sibling sharing
 /// the same string prefix. A file rule is exact and never applies to a directory.
 fn applies_to(&self, path: &str, directory: bool) -> bool {
  match self.kind {
   Kind::Directory => below(&self.path, path),
   Kind::File => !directory && self.path == path,
  }
 }
}
impl Policy{
 /// Compare the whole policy payload while preserving independently verified
 /// workspace and catalog Binding identities. Not a rebinding or write grant.
 #[doc(hidden)] pub fn same_projected_policy(&self,other:&Self)->bool{
  let Self{binding:_,revision,default,rules,history_enabled,history_max_versions,history_strategy,history_recent_delete_seconds,recycle_enabled,recycle_strategy,recycle_retention,recycle_delete_delay_seconds,levels,level_only_since}=self;
  *revision==other.revision&&*default==other.default&&rules==&other.rules&&*history_enabled==other.history_enabled&&*history_max_versions==other.history_max_versions
   &&*history_strategy==other.history_strategy&&*history_recent_delete_seconds==other.history_recent_delete_seconds&&*recycle_enabled==other.recycle_enabled
   &&*recycle_strategy==other.recycle_strategy&&*recycle_retention==other.recycle_retention&&*recycle_delete_delay_seconds==other.recycle_delete_delay_seconds
   &&levels==&other.levels&&*level_only_since==other.level_only_since
 }

 /// Typed metadata projection to a separately authenticated route binding.
 #[doc(hidden)] pub fn project_for_binding(&self,binding:&Binding)->Self{
   let mut p=self.clone();p.binding=binding.clone();p
 }
 pub fn revision(&self)->u64{self.revision}
 pub fn binding(&self)->&Binding{&self.binding}
 pub fn default_effective(&self)->Effective{self.default}
 pub fn rules(&self)->&[Rule]{&self.rules}
 /// Per remote-root request only; actual provider history/move authority is independent.
 pub fn history_enabled(&self)->bool{self.history_enabled}
 pub fn history_max_versions(&self)->Option<u32>{self.history_max_versions}
 pub fn history_strategy(&self)->crate::remote_history::HistoryStrategy{self.history_strategy}
 pub fn history_recent_delete_seconds(&self)->u32{self.history_recent_delete_seconds}
 pub fn recycle_enabled(&self)->Option<bool>{self.recycle_enabled}
 pub fn recycle_strategy(&self)->crate::remote_recycle::RecycleStrategy{self.recycle_strategy}
 pub fn recycle_retention(&self)->crate::remote_recycle::RecycleRetention{self.recycle_retention}
 pub fn recycle_delete_delay_seconds(&self)->u32{self.recycle_delete_delay_seconds}
 pub fn with_recycle(mut self,enabled:Option<bool>,strategy:crate::remote_recycle::RecycleStrategy,retention:crate::remote_recycle::RecycleRetention)->Result<Self>{
  self.recycle_enabled=enabled;self.recycle_strategy=strategy;self.recycle_retention=retention;self.checked()
 }
 pub fn with_recycle_delete_delay_seconds(mut self,seconds:u32)->Result<Self>{self.recycle_delete_delay_seconds=seconds;self.checked()}

 pub fn with_history_recent_delete_seconds(mut self,seconds:u32)->Result<Self>{self.history_recent_delete_seconds=seconds;self.checked()}
 /// Desired root policy only; no provider authority and no physical action.
 pub fn with_history(mut self,enabled:bool,max:Option<u32>,strategy:crate::remote_history::HistoryStrategy)->Result<Self>{self.history_enabled=enabled;self.history_max_versions=max;self.history_strategy=strategy;self.checked()}
 pub fn new(binding:Binding,default:Effective,rules:Vec<Rule>)->Result<Self>{Self{binding,revision:0,default,rules,history_enabled:false,history_max_versions:None,history_strategy:Default::default(),history_recent_delete_seconds:default_recent_delete_seconds(),recycle_enabled:None,recycle_strategy:Default::default(),recycle_retention:Default::default(),recycle_delete_delay_seconds:default_recycle_delete_delay_seconds(),levels:WriteLevels::default(),level_only_since:None}.checked()}
 // Only an explicitly enrolled fresh Direct catalog may persist this initial
 // revision in its independent durable policy pair. It is not a write grant.
 #[doc(hidden)] pub fn for_initial_direct_processor_catalog(mut self)->Result<Self>{if self.revision!=0{return Err(Error::Conflict)}self.revision=1;self.checked()}
 /// Transform-only draft retains workspace-wide remote management and every
 /// future independent policy field. The caller reinstalls validated levels
 /// and assigns the committed revision, exactly as for the previous drafts.
 #[doc(hidden)] pub fn transform_rules_draft(&self,default:Effective,rules:Vec<Rule>)->Result<Self>{
  let mut draft=self.clone();draft.default=default;draft.rules=rules;draft.revision=0;
  draft.levels=WriteLevels::default();draft.level_only_since=None;draft.checked()
 }
 /// The same rules as another owner stores them. A stored policy starts at
 /// revision 1, a Pack/Split route that was never edited at 0.
 #[doc(hidden)] pub fn for_owner(&self,binding:Binding)->Self{
  let mut own=self.clone();own.binding=binding;own.revision=own.revision.max(1);own
 }
 /// Preserve typed policy fields while assigning the owner's next revision.
 /// The Direct level-only compatibility marker is recomputed by its caller.
 #[doc(hidden)] pub fn materialize_owner_revision(&self,revision:u64)->Result<Self>{
  let mut draft=self.clone();draft.revision=revision;draft.level_only_since=None;draft.checked()
 }
 pub fn compression_level(&self, path:&str, directory:bool)->u8 {
  let path=path.to_lowercase();
  // Reverse normalized rule order finds the nearest explicit algorithm. A
  // narrower rule that changes only another field does not erase inheritance.
  let mode=self.rules.iter().rev()
   .filter(|r|r.applies_to(&path,directory))
   .find_map(|r|r.patch.compress)
   .unwrap_or(self.default.compress);
  self.levels.resolve_for_mode(&path,directory,mode.mode())
 }
 // An encoder-strength-only edit affects future writes but does not invalidate
 // already proven write recipes. Never extend this exception to changes in
 // compression algorithm, naming, encryption, packing or path scope.
 #[doc(hidden)] pub fn compatible_write_revision(&self, recorded:u64)->u64 {
  if self.level_only_since.is_some_and(|first| (first..=self.revision).contains(&recorded)) {
   recorded
  } else { self.revision }
 }
 pub fn checked(mut self)->Result<Self>{
  self.recycle_retention.validate().map_err(|_|Error::Invalid)?;
  crate::remote_recycle::recycle_delete_delay_ms(self.recycle_delete_delay_seconds).map_err(|_|Error::Invalid)?;
  crate::remote_history::recent_window_ms(self.history_recent_delete_seconds).map_err(|_|Error::Invalid)?;
  if self.history_max_versions==Some(0)||(self.history_enabled&&self.history_max_versions.is_none()){return Err(Error::Invalid)}
  if self.level_only_since.is_some_and(|first|first==0 || first>=self.revision){return Err(Error::Invalid)}
  self.levels.validate().map_err(|_|Error::Invalid)?;
  if self.rules.len()>4096{return Err(Error::Invalid)}
  let mut seen=BTreeSet::new();
  for r in &mut self.rules {r.path=normalize(&r.path)?;if !seen.insert((r.path.clone(),r.kind)){return Err(Error::Conflict)}}
  for (kind,entries) in [(Kind::Directory,&self.levels.directories),(Kind::File,&self.levels.files)] {
   for path in entries.keys() {
    if !seen.contains(&(path.clone(),kind)){return Err(Error::Invalid)}
   }
  }
  // Multiple distinct kinds for one exact logical path are not trusted metadata.
  let mut paths=BTreeSet::new();for r in &self.rules{if !paths.insert(r.path.clone()){return Err(Error::Conflict)}}
  // A strict ancestor is always shorter than its descendant. Sorting here is
  // part of the stable persisted policy/digest, not merely an optimization.
  self.rules.sort_by_key(|r|(r.path.len(),r.path.clone(),r.kind));
  if self.levels.default!=0&&!valid_compression_level(self.default.compress.mode(),self.levels.default.into()){return Err(Error::Invalid)}
  // Check explicit strengths against the nearest algorithm override, including
  // ancestors changed by a later edit. Inherited strengths are resolved at use.
  let mut directories=BTreeMap::new();
  for rule in &self.rules {
   let entries=match rule.kind{Kind::Directory=>&self.levels.directories,Kind::File=>&self.levels.files};
   if let Some(&level)=entries.get(&rule.path).filter(|&&level|level!=0) {
    let mode=rule.patch.compress.unwrap_or_else(||{
     let mut path=rule.path.as_str();
     while let Some((parent,_))=path.rsplit_once('/') {
      if let Some(&mode)=directories.get(parent){return mode}
      path=parent;
     }
     self.default.compress
    });
    if !valid_compression_level(mode.mode(),level.into()){return Err(Error::Invalid)}
   }
   if let (Kind::Directory,Some(mode))=(rule.kind,rule.patch.compress){directories.insert(rule.path.as_str(),mode);}
  }
  Ok(self)
 }
 pub fn resolve(&self,b:&Binding,p:&str,authorized:bool,key_ready:bool)->Result<Effective>{
  if b!=&self.binding||!authorized{return Err(Error::WrongRoot)}
  let p=normalize(p)?;let mut e=self.default;
  // The public resolve operation describes a file. Apply each matching rule
  // broad-to-specific and independently per field; a child content-crypt
  // override, for example, must not reset compression or pack inherited earlier.
  for r in &self.rules {
   if r.applies_to(&p,false) { r.patch.apply(&mut e); }
  }
  if (e.content_crypt||e.name!=NameMode::Plain||e.self_preview)&&!key_ready{return Err(Error::MissingKey)}
  Ok(e)
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub enum Preview{Provider,EncryptedSelfHosted,UnavailableMissingKey}
pub fn preview(e:Effective,key_ready:bool)->Preview{
 let transformed=e.content_crypt||e.name!=NameMode::Plain||e.compress!=Compression::Off||e.pack||e.self_preview;
 if !transformed{Preview::Provider}else if key_ready{Preview::EncryptedSelfHosted}else{Preview::UnavailableMissingKey}
}

// Managed-compatible streaming recipe. Only an independently verified policy
// binding/revision/digest can freeze a route. Ordinary external pair publication
// is not upgraded to an atomic protocol by this value. Pack and encrypted names
// are deliberately unsupported until their production routes are available.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub enum ManagedPreviewRoute{Provider,EncryptedSelfHosted,UnavailableMissingKey}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedWriteRecipe{
 #[doc(hidden)] pub binding:Binding,#[doc(hidden)] pub path:String,#[doc(hidden)] pub policy_revision:u64,pub(crate) policy_digest:String,
 #[serde(default,skip_serializing_if="default_compression_level")]
 #[doc(hidden)] pub compression_level:u8,
 #[doc(hidden)] pub requested:crate::logical_object::StreamMode,#[doc(hidden)] pub naming:crate::logical_object::PlainNaming,
 #[doc(hidden)] pub content_crypt:bool,#[doc(hidden)] pub key_version:Option<u32>,pub(crate) preview:ManagedPreviewRoute,
}
fn default_compression_level(level:&u8)->bool{*level==0}
impl ManagedWriteRecipe{
 #[doc(hidden)] pub fn policy_digest(policy:&Policy)->Result<String>{
  let policy=policy.clone().checked()?;
  serde_json::to_vec(&policy).map(|v|blake3::hash(&v).to_hex().to_string()).map_err(|_|Error::Invalid)
 }
 #[doc(hidden)] pub fn freeze(policy:&Policy,b:&Binding,path:&str,authorized:bool,key_ready:bool,key_version:u32,trusted_revision:u64,trusted_digest:&str)->Result<Self>{
  use crate::logical_object::{StreamMode,PlainNaming};
  if policy.binding()!=b||!authorized{return Err(Error::WrongRoot)}
  if policy.revision()!=trusted_revision||Self::policy_digest(policy)?!=trusted_digest{return Err(Error::Conflict)}
  let e=policy.resolve(b,path,authorized,key_ready)?;
  if e.name!=NameMode::Plain||e.pack{return Err(Error::Unsupported)}
  if e.content_crypt&&key_version!=1{return Err(Error::Unsupported)}
  let requested=match e.compress{Compression::Off=>StreamMode::Raw,Compression::Gzip=>StreamMode::Gzip,Compression::Zstd=>StreamMode::Zstd};
  let preview=match preview(e,key_ready){Preview::Provider=>ManagedPreviewRoute::Provider,Preview::EncryptedSelfHosted=>ManagedPreviewRoute::EncryptedSelfHosted,Preview::UnavailableMissingKey=>ManagedPreviewRoute::UnavailableMissingKey};
  Ok(Self{binding:b.clone(),path:path.to_owned(),policy_revision:trusted_revision.checked_add(1).ok_or(Error::Invalid)?,policy_digest:trusted_digest.to_owned(),compression_level:policy.compression_level(path,false),requested,naming:if e.content_crypt{PlainNaming::RcloneBinSuffix}else{PlainNaming::RcloneNoSuffix},content_crypt:e.content_crypt,key_version:e.content_crypt.then_some(key_version),preview})
 }
 #[doc(hidden)] pub fn matches_record(&self,r:&crate::logical_object::Record)->bool{
  use crate::logical_object::{Layout,StreamMode};
  r.version==1&&r.binding==self.binding&&r.logical_path==self.path&&self.path.rsplit('/').next()==Some(r.logical_name.as_str())&&r.policy_revision==self.policy_revision&&
  r.naming==self.naming&&r.content_crypt==self.content_crypt&&r.key_version==self.key_version&&
  match (self.requested,&r.layout){
   (StreamMode::Raw,Layout::CompatibleSingle)=>r.sidecar.is_none(),
   (StreamMode::Gzip,Layout::CompatiblePair{actual_mode})=>r.sidecar.is_some()&&matches!(*actual_mode,0|2),
   (StreamMode::Zstd,Layout::CompatiblePair{actual_mode})=>r.sidecar.is_some()&&matches!(*actual_mode,0|4),
   _=>false,
  }
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]pub enum ActualCompression{Raw,Gzip,ZstdStream,RcloneSeekableZstd}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub enum ActualNaming{LegacyOriginal,PlainWithSuffix(String),StandardBase32,StandardBase64}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub enum ObjectLayout{LegacySingleObject,RcloneTwoObject,CloudSyncPackV1}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEntry{
 pub logical_id:String,pub object_id:String,pub logical_revision:u64,pub policy_revision:u64,pub compression:ActualCompression,pub content_crypt:bool,pub name_mode:NameMode,pub actual_naming:ActualNaming,pub object_layout:ObjectLayout,pub layout_version:u32,pub key_version:Option<u32>,pub stored_digest:String,pub logical_digest:String
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest{pub generation:u64,pub entries:BTreeMap<String,ManifestEntry>}
fn digest(data:&[u8])->String{blake3::hash(data).to_hex().to_string()}
/// Model of generation publication, not a network write or auth grant.
/// The decoder must use the recorded actual format and reject unknown/corrupt data.
pub fn replace_if_verified(m:&Manifest,expected:u64,id:&str,old_revision:u64,new:ManifestEntry,stored:&[u8],decode:impl FnOnce(&ManifestEntry,&[u8])->Result<Vec<u8>>,conditional:bool)->Result<Manifest>{
 if !conditional{return Err(Error::Unsupported)}
 if m.generation!=expected{return Err(Error::Conflict)}
 let old=m.entries.get(id).ok_or(Error::Invalid)?;
 if old.logical_revision!=old_revision||new.logical_id!=id||new.logical_revision!=old_revision.checked_add(1).ok_or(Error::Invalid)?||new.object_id==old.object_id{return Err(Error::Conflict)}
 let known_layout=match new.object_layout{ObjectLayout::LegacySingleObject=>matches!(new.layout_version,1|2),ObjectLayout::RcloneTwoObject|ObjectLayout::CloudSyncPackV1=>new.layout_version==1};
 if !known_layout||new.stored_digest!=digest(stored)||old.logical_digest!=new.logical_digest{return Err(Error::Corrupt)}
 let naming_matches=match (&new.name_mode,&new.actual_naming){(NameMode::Plain,ActualNaming::LegacyOriginal)=>true,(NameMode::Plain,ActualNaming::PlainWithSuffix(s))=>s.starts_with('.')&&s.len()<=64&&!s[1..].is_empty()&&!s.chars().any(|c|c.is_control()||"/\\:<>|?*\"".contains(c)),(NameMode::StandardBase32,ActualNaming::StandardBase32)|(NameMode::StandardBase64,ActualNaming::StandardBase64)=>true,_=>false};
 if !naming_matches{return Err(Error::Corrupt)}
 if (new.content_crypt||new.name_mode!=NameMode::Plain)&&new.key_version.is_none_or(|v|v==0){return Err(Error::MissingKey)}
 let decoded=decode(&new,stored)?;if new.logical_digest!=digest(&decoded){return Err(Error::Corrupt)}
 let mut next=m.clone();next.generation=expected.checked_add(1).ok_or(Error::Invalid)?;next.entries.insert(id.into(),new);Ok(next)
}
/// Local client policy store, separate from AllowRoots and manual exclusion rules.
/// A missing policy preserves the legacy configured effective default.
pub struct LocalProcessorPolicyStore{
 directory:PathBuf,binding:Binding,legacy:Effective,
 #[cfg(windows)] canonical_directory:PathBuf,
 #[cfg(windows)] directory_id:String,
}
impl LocalProcessorPolicyStore{
 pub fn open(directory:PathBuf,binding:Binding,legacy:Effective)->Result<Self>{
  // tempfile's Windows no-clobber persistence passes the destination to a
  // native Win32 rename. Use the standard canonical extended path for both
  // staged and destination paths, but only after pinned physical-ID verification.
  #[cfg(windows)]
  let (canonical_directory,directory_id)={
   use crate::managed_local_security as security;
   let directory_id=security::identity(&directory,true).map_err(|_|Error::Invalid)?;
   let canonical_directory=directory.canonicalize()?;
   if security::identity(&canonical_directory,true).map_err(|_|Error::Invalid)?!=directory_id||
      security::identity(&directory,true).map_err(|_|Error::Invalid)?!=directory_id{return Err(Error::Invalid)}
   (canonical_directory,directory_id)
  };
  let store=Self{directory,binding,legacy,#[cfg(windows)] canonical_directory,#[cfg(windows)] directory_id};
  store.verify_directory()?;Ok(store)
 }
 fn verify_directory(&self)->Result<()>{
  let m=fs::symlink_metadata(&self.directory)?;if !m.is_dir()||m.file_type().is_symlink(){return Err(Error::Invalid)}
  #[cfg(windows)] {
   use std::os::windows::fs::MetadataExt;
   use crate::managed_local_security as security;
   if m.file_attributes()&0x400!=0||
      self.directory.canonicalize()?!=self.canonical_directory||
      security::identity(&self.directory,true).map_err(|_|Error::Invalid)?!=self.directory_id||
      security::identity(&self.canonical_directory,true).map_err(|_|Error::Invalid)?!=self.directory_id{return Err(Error::Invalid)}
  }
  Ok(())
 }
 fn io_directory(&self)->&std::path::Path{
  #[cfg(windows)] {&self.canonical_directory}
  #[cfg(not(windows))] {&self.directory}
 }
 fn generation_path(&self,n:u64)->PathBuf{self.io_directory().join(format!(".cloudsync-processors-{n:020}"))}
 pub fn load(&self)->Result<Policy>{
  self.verify_directory()?;let mut n=0u64;let mut count=0u64;
  for entry in fs::read_dir(self.io_directory())?{let e=entry?;let name=e.file_name();let name=name.to_str().ok_or(Error::Invalid)?;
   if let Some(s)=name.strip_prefix(".cloudsync-processors-"){
    if s.len()!=20||!s.bytes().all(|b|b.is_ascii_digit())||!e.file_type()?.is_file(){return Err(Error::Corrupt)}
    let v=s.parse::<u64>().map_err(|_|Error::Corrupt)?;if v==0{return Err(Error::Corrupt)}
    n=n.max(v);count=count.checked_add(1).ok_or(Error::Corrupt)?;
   }
  }
  if n==0{return Policy::new(self.binding.clone(),self.legacy,vec![])}
  if n!=count{return Err(Error::Corrupt)}
  let path=self.generation_path(n);let m=fs::symlink_metadata(&path)?;
  if !m.is_file()||m.file_type().is_symlink()||m.len()>1024*1024{return Err(Error::Corrupt)}
  #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{return Err(Error::Corrupt)}}
  let mut data=Vec::new();
  #[cfg(windows)] let file=crate::managed_local_security::open_regular_read(&path).map_err(|_|Error::Corrupt)?;
  #[cfg(not(windows))] let file=fs::File::open(path)?;
  file.take(1024*1024+1).read_to_end(&mut data)?;
  self.verify_directory()?;
  if data.len()>1024*1024{return Err(Error::Corrupt)}
  let p:Policy=serde_json::from_slice(&data).map_err(|_|Error::Corrupt)?;
  if p.binding!=self.binding{return Err(Error::WrongRoot)}
  if p.revision!=n{return Err(Error::Corrupt)}
  p.checked()
 }
 /// Cancel is an immediate no-op. A policy save does not transform any existing file.
 pub fn apply(&self,expected:u64,replacement:Option<Policy>,key_ready:bool)->Result<Option<Policy>>{
  let Some(mut next)=replacement else{return Ok(None)};
  if next.binding!=self.binding{return Err(Error::WrongRoot)}
  next=next.checked()?;
  if !key_ready && (next.default.content_crypt || next.default.name!=NameMode::Plain || next.default.self_preview ||
     next.rules.iter().any(|r|r.patch.content_crypt==Some(true)||r.patch.name.is_some_and(|n|n!=NameMode::Plain)||r.patch.self_preview==Some(true))){
      return Err(Error::MissingKey)
  }
  let current=self.load()?;if current.revision!=expected{return Err(Error::Conflict)}
  if current.default==next.default&&current.rules==next.rules&&current.levels==next.levels{return Ok(Some(current))}
  next.revision=expected.checked_add(1).ok_or(Error::Invalid)?;
  let bytes=serde_json::to_vec(&next).map_err(|_|Error::Invalid)?;if bytes.len()>1024*1024{return Err(Error::Invalid)}
  self.verify_directory()?;
  let mut staged=tempfile::NamedTempFile::new_in(self.io_directory())?;
  staged.write_all(&bytes)?;staged.as_file().sync_all()?;
  self.verify_directory()?;
  staged.persist_noclobber(self.generation_path(next.revision)).map_err(|e|Error::from(e.error))?;
  self.verify_directory()?;
  sync_dir(self.io_directory()).map_err(|_|Error::Io(io::ErrorKind::Other))?;
  Ok(Some(next))
 }
}
#[cfg(test)] mod tests {
use super::*;
fn fixture(label:&str)->PathBuf{let d=std::env::temp_dir().join(format!("dot-processor-scope-{}-{label}",std::process::id()));assert!(!d.exists());fs::create_dir(&d).unwrap();d}
fn binding()->Binding{Binding::new("test","synthetic-instance","authorized-root").unwrap()}
fn policy()->Policy{
 Policy{binding:binding(),revision:0,history_enabled:false,history_max_versions:None,history_strategy:Default::default(),history_recent_delete_seconds:default_recent_delete_seconds(),recycle_enabled:None,recycle_strategy:Default::default(),recycle_retention:Default::default(),recycle_delete_delay_seconds:default_recycle_delete_delay_seconds(),levels:WriteLevels::default(),level_only_since:None,default:Effective::default(),rules:vec![
 Rule{kind:Kind::Directory,path:"Data".into(),patch:Patch{content_crypt:Some(true),compress:Some(Compression::Zstd),pack:Some(true),..Patch::default()}},
 Rule{kind:Kind::Directory,path:"Data/Public".into(),patch:Patch{content_crypt:Some(false),..Patch::default()}},
 Rule{kind:Kind::File,path:"Data/Public/secret.txt".into(),patch:Patch{name:Some(NameMode::StandardBase64),pack:Some(false),..Patch::default()}}
 ]}.checked().unwrap()
}
#[test]
fn shared_rule_applicability_respects_path_boundaries_and_file_kind() {
 let directory = Rule { kind: Kind::Directory, path: "data".into(), patch: Patch::default() };
 let file = Rule { kind: Kind::File, path: "data/file.txt".into(), patch: Patch::default() };
 assert!(directory.applies_to("data", true));
 assert!(directory.applies_to("data/file.txt", false));
 assert!(!directory.applies_to("database/file.txt", false));
 assert!(!directory.applies_to("data2", true));
 assert!(file.applies_to("data/file.txt", false));
 assert!(!file.applies_to("data/file.txt", true));
 assert!(!file.applies_to("data/file.txt/child", false));
}
#[test]fn inheritance_and_independent_crypt_and_authorized_root(){
 let p=policy();let b=binding();let e=p.resolve(&b,"data/inside.txt",true,true).unwrap();assert!(e.content_crypt);assert_eq!(e.name,NameMode::Plain);assert_eq!(e.compress,Compression::Zstd);assert!(e.pack);
 let e=p.resolve(&b,"DATA/PUBLIC/secret.txt",true,true).unwrap();assert!(!e.content_crypt);assert_eq!(e.name,NameMode::StandardBase64);assert!(!e.pack);
 let e=p.resolve(&b,"DATA/PUBLIC/other.txt",true,true).unwrap();assert!(!e.content_crypt);assert_eq!(e.name,NameMode::Plain);assert!(e.pack);
 assert_eq!(p.resolve(&b,"Data2/file.txt",true,true),Ok(Effective::default()));
 assert_eq!(p.resolve(&b,"Data/inside.txt",false,true),Err(Error::WrongRoot));assert_eq!(p.resolve(&b,"Data/inside.txt",true,false),Err(Error::MissingKey));
 assert_eq!(p.resolve(&b,"Data/public/other.txt",true,false).map(|x|preview(x,false)),Ok(Preview::UnavailableMissingKey));
 assert_eq!(preview(e,true),Preview::EncryptedSelfHosted);
 assert_eq!(preview(Effective::default(),false),Preview::Provider);
}
#[test]fn revision_cancel_restart_and_conflict(){
 let root=fixture("policy");let p=policy();let store=LocalProcessorPolicyStore::open(root.clone(),binding(),Effective::default()).unwrap();
 let before=fs::read_dir(&root).unwrap().count();assert_eq!(store.apply(123,None,false),Ok(None));assert_eq!(fs::read_dir(&root).unwrap().count(),before);
 assert_eq!(store.apply(0,Some(p.clone()),false),Err(Error::MissingKey));assert_eq!(fs::read_dir(&root).unwrap().count(),before);
 let saved=store.apply(0,Some(p.clone()),true).unwrap().unwrap();assert_eq!(saved.revision,1);
 let reopened=LocalProcessorPolicyStore::open(root.clone(),binding(),Effective::default()).unwrap().load().unwrap();assert_eq!(saved,reopened);assert_eq!(reopened.resolve(&binding(),"Data/inside.txt",true,true),p.resolve(&binding(),"Data/inside.txt",true,true));
 assert_eq!(store.apply(0,Some(p.clone()),true),Err(Error::Conflict));assert_eq!(fs::read_dir(&root).unwrap().count(),1);
 let mut bad=p.clone();bad.rules.push(bad.rules[0].clone());assert_eq!(bad.checked(),Err(Error::Conflict));
}
#[test]fn race_worker(){
 use std::process;
 let Ok(root)=std::env::var("CS_PROCESSOR_POLICY_SYNTHETIC")else{return};
 let store=LocalProcessorPolicyStore::open(PathBuf::from(root),binding(),Effective::default()).unwrap();
 let mode=std::env::var("CS_PROCESSOR_POLICY_MODE").unwrap();
 if mode=="reader"{let current=store.load().unwrap();assert_eq!(current.revision(),1);assert_eq!(current.rules.len(),1);println!("READ_OK");return}
 let patch=if mode=="gzip"{Patch{compress:Some(Compression::Gzip),..Patch::default()}}else{Patch{compress:Some(Compression::Zstd),..Patch::default()}};
 let p=Policy::new(binding(),Effective::default(),vec![Rule{kind:Kind::Directory,path:"Data".into(),patch}]).unwrap();
 match store.apply(0,Some(p),true){Ok(Some(p)) if p.revision()==1=>println!("COMMIT_WIN"),Err(Error::Conflict)=>println!("COMMIT_CONFLICT"),x=>panic!("{x:?}")}
 let _=process::id();
}
#[test]fn competing_processes_and_independent_reader(){
 use std::process::{Command,Stdio};
 let dir=fixture("race");let exe=std::env::current_exe().unwrap();
 let run=|m:&str|Command::new(&exe).args(["--exact","processor_policy::tests::race_worker","--nocapture"]).env("CS_PROCESSOR_POLICY_SYNTHETIC",&dir).env("CS_PROCESSOR_POLICY_MODE",m).stdout(Stdio::piped()).spawn().unwrap();
 let (a,b)=(run("gzip"),run("zstd"));let logs=[a.wait_with_output().unwrap(),b.wait_with_output().unwrap()];assert!(logs.iter().all(|x|x.status.success()));
 assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("COMMIT_WIN")).count(),1);
 assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("COMMIT_CONFLICT")).count(),1);
 let reader=run("reader").wait_with_output().unwrap();assert!(reader.status.success()&&String::from_utf8_lossy(&reader.stdout).contains("READ_OK"));
 println!("independent processor policy race evidence={}",dir.display());
}
#[test]fn verified_replace_keeps_old_objects_and_reads_actual_format(){
 let dir=fixture("objects");let bytes=b"synthetic payload";
 let old=ManifestEntry{logical_id:"file".into(),object_id:"old".into(),logical_revision:1,policy_revision:0,compression:ActualCompression::Raw,content_crypt:false,name_mode:NameMode::Plain,actual_naming:ActualNaming::LegacyOriginal,object_layout:ObjectLayout::LegacySingleObject,layout_version:1,key_version:None,stored_digest:digest(bytes),logical_digest:digest(bytes)};
 let mut entries=BTreeMap::new();entries.insert("file".into(),old.clone());let m=Manifest{generation:1,entries};fs::write(dir.join("old"),bytes).unwrap();
 let t=wps365_sdk::transform::TransformV2::new(wps365_sdk::transform::TransformConfigV2{encrypt:true,compress:wps365_sdk::transform::CompressModeV2::Zstd,crypt_password:"synthetic-only".into(),crypt_password2:None,gzip_level:3}).unwrap();
 let stored=t.encode_bytes(bytes).unwrap();let decode=|_:&ManifestEntry,b:&[u8]|t.decode_bytes(b).map_err(|_|Error::Corrupt);fs::write(dir.join("candidate"),&stored).unwrap();
 let new=ManifestEntry{object_id:"candidate".into(),logical_revision:2,policy_revision:1,compression:ActualCompression::ZstdStream,content_crypt:true,key_version:Some(1),stored_digest:digest(&stored),..old.clone()};
 // The streaming fixture does not claim the seekable remote format; record the actual test layout separately.
 let mut actual=new.clone();actual.layout_version=2;
 assert_eq!(replace_if_verified(&m,1,"file",1,actual.clone(),&stored,decode,false),Err(Error::Unsupported));
 assert_eq!(replace_if_verified(&m,0,"file",1,actual.clone(),&stored,decode,true),Err(Error::Conflict));
 assert_eq!(replace_if_verified(&m,1,"file",1,actual.clone(),b"corrupt",decode,true),Err(Error::Corrupt));
 let mut unknown=actual.clone();unknown.layout_version=999;assert_eq!(replace_if_verified(&m,1,"file",1,unknown,&stored,decode,true),Err(Error::Corrupt));
 let mut no_key=actual.clone();no_key.key_version=None;assert_eq!(replace_if_verified(&m,1,"file",1,no_key,&stored,decode,true),Err(Error::MissingKey));
 let mut mismatch=actual.clone();mismatch.actual_naming=ActualNaming::StandardBase64;assert_eq!(replace_if_verified(&m,1,"file",1,mismatch,&stored,decode,true),Err(Error::Corrupt));
 let published=replace_if_verified(&m,1,"file",1,actual,&stored,decode,true).unwrap();
 assert_eq!(published.generation,2);assert_eq!(m.entries["file"],old);assert_eq!(fs::read(dir.join("old")).unwrap(),bytes);
 let reopened:Manifest=serde_json::from_slice(&serde_json::to_vec(&published).unwrap()).unwrap();let actual_record=&reopened.entries["file"];
 assert_eq!(actual_record.policy_revision,1);assert!(actual_record.content_crypt);
 assert_eq!(t.decode_bytes(&fs::read(dir.join(&actual_record.object_id)).unwrap()).unwrap(),bytes);
 assert!(t.decode_bytes(b"not valid ciphertext").is_err());
}

}
#[cfg(all(test,windows))]
mod windows_extended_policy_path_tests {
 use super::*;
 use std::os::windows::ffi::OsStrExt;
 #[test]
 fn policy_generation_over_264_utf16_reopens_and_never_clobbers(){
  let owned=tempfile::tempdir().unwrap();
  let mut dir=owned.path().to_path_buf();
  while dir.as_os_str().encode_wide().count()<224 {
   dir=dir.join("ordinary-synthetic-policy-child");fs::create_dir(&dir).unwrap();
  }
  let logical_gen=dir.join(".cloudsync-processors-00000000000000000001");
  assert!(logical_gen.as_os_str().encode_wide().count()>=264);
  let b=Binding::new("test","synthetic-long-instance","synthetic-long-root").unwrap();
  let legacy=Effective{content_crypt:true,compress:Compression::Gzip,..Effective::default()};
  let store=LocalProcessorPolicyStore::open(dir.clone(),b.clone(),legacy).unwrap();
  let p0=store.load().unwrap();assert_eq!(p0.revision(),0);
  let next=Policy::new(b.clone(),Effective::default(),vec![]).unwrap();
  let p1=store.apply(0,Some(next),true).unwrap().unwrap();assert_eq!(p1.revision(),1);
  let gen=store.generation_path(1);assert!(gen.as_os_str().encode_wide().count()>=264);
  let original=fs::read(&gen).unwrap();
  let stale=Policy::new(b.clone(),Effective{pack:true,..Effective::default()},vec![]).unwrap();
  assert_eq!(store.apply(0,Some(stale),true),Err(Error::Conflict));
  assert_eq!(fs::read(&gen).unwrap(),original);
  drop(store);
  let reopened=LocalProcessorPolicyStore::open(dir,b,legacy).unwrap();
  assert_eq!(reopened.load().unwrap(),p1);
  assert_eq!(fs::read(reopened.generation_path(1)).unwrap(),original);
 }
}
#[cfg(test)]
mod managed_recipe_tests{
 use super::*;
 use crate::logical_object::{Layout,Record,ObjectRef,PlainNaming};
 fn test_binding()->Binding{Binding::new("test","recipe-instance","recipe-root").unwrap()}
 fn reference()->ObjectRef{ObjectRef{wire_name:"synthetic".into(),id:"a".repeat(64),size:1}}
 fn record(r:&ManagedWriteRecipe,layout:Layout)->Record{let sidecar=matches!(&layout,Layout::CompatiblePair{..}).then(reference);Record{version:1,binding:r.binding.clone(),logical_path:r.path.clone(),logical_name:r.path.rsplit('/').next().unwrap().into(),policy_revision:r.policy_revision,logical_size:1,logical_digest:"b".repeat(64),layout,naming:r.naming,content_crypt:r.content_crypt,key_version:r.key_version,data:reference(),sidecar}}
 #[test]
 fn recursive_exact_override_freezes_recipe_and_rejects_incompatible_receipt(){
  let b=test_binding();let mut p=Policy::new(b.clone(),Effective::default(),vec![
   Rule{kind:Kind::Directory,path:"docs".into(),patch:Patch{content_crypt:Some(true),compress:Some(Compression::Gzip),..Patch::default()}},
   Rule{kind:Kind::File,path:"docs/plain.txt".into(),patch:Patch{content_crypt:Some(false),compress:Some(Compression::Zstd),..Patch::default()}},
  ]).unwrap();p.revision=7;
  let hash=ManagedWriteRecipe::policy_digest(&p).unwrap();
  let gzip=ManagedWriteRecipe::freeze(&p,&b,"docs/sub/secret.txt",true,true,1,7,&hash).unwrap();
  assert!(gzip.content_crypt&&gzip.key_version==Some(1)&&gzip.naming==PlainNaming::RcloneBinSuffix);
  assert_eq!(gzip.preview,ManagedPreviewRoute::EncryptedSelfHosted);
  assert!(gzip.matches_record(&record(&gzip,Layout::CompatiblePair{actual_mode:2})));
  assert!(gzip.matches_record(&record(&gzip,Layout::CompatiblePair{actual_mode:0})));
  assert!(!gzip.matches_record(&record(&gzip,Layout::CompatiblePair{actual_mode:4})));
  let mut wrong=record(&gzip,Layout::CompatiblePair{actual_mode:2});wrong.key_version=Some(2);assert!(!gzip.matches_record(&wrong));
  let mut wrong=record(&gzip,Layout::CompatiblePair{actual_mode:2});wrong.policy_revision=7;assert!(!gzip.matches_record(&wrong));
  let clear=ManagedWriteRecipe::freeze(&p,&b,"docs/plain.txt",true,true,1,7,&hash).unwrap();
  assert!(!clear.content_crypt&&clear.key_version.is_none()&&clear.naming==PlainNaming::RcloneNoSuffix);
  assert!(clear.matches_record(&record(&clear,Layout::CompatiblePair{actual_mode:4})));
  assert_eq!(clear.preview,ManagedPreviewRoute::EncryptedSelfHosted);
  let outside=ManagedWriteRecipe::freeze(&p,&b,"docs-other/one.txt",true,true,1,7,&hash).unwrap();
  assert!(outside.matches_record(&record(&outside,Layout::CompatibleSingle)));
  assert_eq!(outside.preview,ManagedPreviewRoute::Provider);
  assert_eq!(ManagedWriteRecipe::freeze(&p,&b,"docs/plain.txt",false,true,1,7,&hash),Err(Error::WrongRoot));
  assert_eq!(ManagedWriteRecipe::freeze(&p,&b,"docs/plain.txt",true,true,1,6,&hash),Err(Error::Conflict));
  assert_eq!(ManagedWriteRecipe::freeze(&p,&b,"docs/plain.txt",true,true,1,7,&"0".repeat(64)),Err(Error::Conflict));
  assert_eq!(ManagedWriteRecipe::freeze(&p,&b,"docs/sub/secret.txt",true,false,1,7,&hash),Err(Error::MissingKey));
  let pack=Policy::new(b.clone(),Effective{pack:true,..Effective::default()},vec![]).unwrap();let h=ManagedWriteRecipe::policy_digest(&pack).unwrap();
  assert_eq!(ManagedWriteRecipe::freeze(&pack,&b,"tiny.txt",true,true,1,0,&h),Err(Error::Unsupported));
 }
}

// A non-default legacy/global profile must not be accidentally reset when
// adding scoped overrides. This exercises the real policy store/resolver only,
// not an unimplemented GUI setter or producer activation.
#[cfg(test)]
mod global_override_regression_test {
 use super::*;
 #[test]
 fn existing_global_settings_survive_nested_partial_override_and_reopen(){
  let temp=tempfile::tempdir().unwrap();
  let root=temp.path().to_path_buf();
  let b=Binding::new("test","synthetic-global-instance","synthetic-global-root").unwrap();
  let legacy=Effective{content_crypt:true,compress:Compression::Gzip,..Effective::default()};
  let store=LocalProcessorPolicyStore::open(root.clone(),b.clone(),legacy).unwrap();
  let initial=store.load().unwrap();assert_eq!(initial.revision(),0);
  assert_eq!(initial.resolve(&b,"docs/a.txt",true,true),Ok(legacy));
  assert_eq!(initial.resolve(&b,"outside.txt",true,false),Err(Error::MissingKey));
  let rules=vec![
   Rule{kind:Kind::File,path:"Docs/Nested/plain.txt".into(),patch:Patch{content_crypt:Some(false),..Patch::default()}},
   Rule{kind:Kind::Directory,path:"Docs/Nested".into(),patch:Patch{compress:Some(Compression::Off),..Patch::default()}},
   Rule{kind:Kind::Directory,path:"Docs".into(),patch:Patch{compress:Some(Compression::Zstd),..Patch::default()}},
  ];
  // The intended replacement carries the old global defaults, not a fresh default.
  let desired=Policy::new(b.clone(),legacy,rules).unwrap();
  assert_eq!(store.apply(0,Some(desired.clone()),false),Err(Error::MissingKey));
  assert_eq!(store.apply(0,None,false),Ok(None));
  assert_eq!(store.load().unwrap(),initial);
  assert_eq!(fs::read_dir(&root).unwrap().count(),0);
  let saved=store.apply(0,Some(desired.clone()),true).unwrap().unwrap();assert_eq!(saved.revision(),1);
  let before=fs::read(store.generation_path(1)).unwrap();
  assert_eq!(store.apply(0,Some(desired),true),Err(Error::Conflict));
  assert_eq!(store.apply(1,None,true),Ok(None));
  assert_eq!(fs::read(store.generation_path(1)).unwrap(),before);
  drop(store);
  let reopened=LocalProcessorPolicyStore::open(root,b.clone(),legacy).unwrap().load().unwrap();
  assert_eq!(reopened,saved);
  let cases=[
   ("Outside.txt",legacy),
   ("docs-other/example.txt",legacy),
   ("docs/nested-other/example.txt",Effective{compress:Compression::Zstd,..legacy}),
   ("DOCS/nested/child.txt",Effective{compress:Compression::Off,..legacy}),
   ("docs/NESTED/plain.txt",Effective{content_crypt:false,compress:Compression::Off,..legacy}),
   ("docs/NESTED/plain.txt.bak",Effective{compress:Compression::Off,..legacy}),
  ];
  for (path,expected) in cases{assert_eq!(reopened.resolve(&b,path,true,true),Ok(expected),"{path}");}
  assert_eq!(reopened.resolve(&b,"docs/nested/plain.txt",true,false),Ok(Effective::default()));
  assert_eq!(reopened.resolve(&b,"docs/nested/child.txt",true,false),Err(Error::MissingKey));
  assert_eq!(reopened.resolve(&b,"docs/nested/plain.txt",false,true),Err(Error::WrongRoot));
  let other=Binding::new("test","synthetic-other-instance","synthetic-global-root").unwrap();
  assert_eq!(reopened.resolve(&other,"docs/nested/plain.txt",true,true),Err(Error::WrongRoot));
 }
}
