//! Detached source-only processor property vector planner. Not registered or called.
//! Icons describe the authenticated current *configured* per-file policy, not
//! successful transformation or thumbnail availability. Runtime activation is HOLD.
use cloudsync_base::{allow_roots::Binding,processor_policy::{self,Policy,Effective,Compression,NameMode,Preview,ManagedWriteRecipe}};
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub(super) struct Mask(u8);
impl Mask {
 const CRYPT:u8=1; const COMPRESS:u8=2; const PACK:u8=4; const PREVIEW:u8=8;
 fn checked(v:u8)->Option<Self>{(v&!15==0).then_some(Self(v))}
 fn effective(e:Effective,key_ready:bool)->Option<Self>{
  let preview=match processor_policy::preview(e,key_ready){
   Preview::Provider=>false, Preview::EncryptedSelfHosted=>true,
   Preview::UnavailableMissingKey=>return None,
  };
  Self::checked((if e.content_crypt||e.name!=NameMode::Plain{Self::CRYPT}else{0})|
   (if e.compress!=Compression::Off{Self::COMPRESS}else{0})|
   (if e.pack{Self::PACK}else{0})|(if preview{Self::PREVIEW}else{0}))
 }
 pub(super) fn bits(self)->u8{self.0}
}
/// The authenticated owner must positively prove the durable current policy
/// revision/digest, item grant and key readiness. Never pass UI defaults or an
/// unverified old local policy as the active floor.
pub(super) fn current_config(policy:&Policy,binding:&Binding,path:&str,
 revision:u64,digest:&str,owner_item_grant:bool,key_ready:bool)->Option<Mask>{
 if !owner_item_grant||policy.binding()!=binding||policy.revision()!=revision||
     ManagedWriteRecipe::policy_digest(policy).ok()?.as_str()!=digest{return None}
 Mask::effective(policy.resolve(binding,path,owner_item_grant,key_ready).ok()?,key_ready)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub(super) enum Prior{
 /// Only a fresh owned registration/item with an authenticated durable
 /// never-attempted witness may be represented as NeverPublished.
 NeverPublished,Known(Mask),Unknown
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub(super) enum Plan{
 Publish(Mask),NoChange,HoldUnknown,HoldClear
}
/// Caller integrates into the existing root worker and persists an exact
/// pending whole-vector attempt before SetAsync. An uncertain attempt/restart
/// is Unknown; never infer absent from a missing row or omit old properties.
pub fn plan(previous:Prior,current:Option<Mask>)->Plan{
 let Some(next)=current else{return Plan::HoldUnknown};
 match previous {
  Prior::Unknown=>Plan::HoldUnknown,
  Prior::NeverPublished=>if next.bits()==0{Plan::NoChange}else{Plan::Publish(next)},
  Prior::Known(old) if old.bits()&!next.bits()!=0=>Plan::HoldClear,
  Prior::Known(old) if old==next=>Plan::NoChange,
  Prior::Known(_)=>Plan::Publish(next),
 }
}
// Exact root-worker binding copied from the already-qualified joint Job key.
// These values are an observation, not an authority grant by themselves.
type Digest=[u8;32];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) struct Stamp{
 pub root:Digest,pub item:Digest,pub physical_witness:Digest,
 pub owner_epoch:Digest,pub source_generation:u64,pub source_digest:Digest,
 pub binding_digest:Digest,pub path_digest:Digest,
 pub durable_policy_generation:u64,pub durable_policy_revision:u64,
 pub policy_digest:Digest,pub queue_generation:i64
}
impl Stamp{
 fn valid(self)->bool{
  [self.root,self.item,self.physical_witness,self.owner_epoch,self.source_digest,self.binding_digest,self.path_digest,self.policy_digest]
   .into_iter().all(|v|v!=[0;32])&&self.source_generation>0&&
   self.durable_policy_generation>0&&self.queue_generation>0
 }
}
/// A production implementation must read the actual authenticated current
/// per-item policy pointer, current source record and physical witness from the
/// same owner/epoch and a durable root queue generation. No implementation
/// exists in the current host; never manufacture this from default settings.
pub(super) trait DurableEffectiveOwner {
 fn current(&self)->Option<Stamp>;
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct Pending{pub stamp:Stamp,pub mask:Mask}
/// Require an exact digest, owner queue generation and source observation.
/// Re-check once after resolution; the same current predicate must subsequently
/// be checked under held native handles before and after the only SetAsync.
pub fn qualify(owner:&impl DurableEffectiveOwner,expected:Stamp,
 policy:&Policy,binding:&Binding,path:&str,owner_item_grant:bool,key_ready:bool)->Option<Pending>{
 if !expected.valid()||owner.current()!=Some(expected)||
    *blake3::hash(&serde_json::to_vec(binding).ok()?).as_bytes()!=expected.binding_digest||
    *blake3::hash(path.as_bytes()).as_bytes()!=expected.path_digest{return None}
 let digest=blake3::Hash::from_bytes(expected.policy_digest).to_hex().to_string();
 let mask=current_config(policy,binding,path,expected.durable_policy_revision,&digest,owner_item_grant,key_ready)?;
 (owner.current()==Some(expected)).then_some(Pending{stamp:expected,mask})
}
impl Pending{
 pub(super) fn current(&self,owner:&impl DurableEffectiveOwner)->bool{
  self.stamp.valid()&&owner.current()==Some(self.stamp)
 }
}
// Previous state must be anchored to the same stable root/item/witness and
// acknowledged by the same durable queue, not a path or a missing record.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum JournalPrior{
 Unknown,
 Fresh{stamp:Stamp,never_attempted:bool},
 Acknowledged{stamp:Stamp,mask:Mask,receipt_generation:i64}
}
pub(super) fn plan_qualified(old:JournalPrior,wanted:&Pending)->Plan{
 let same_item=|s:Stamp|s.valid()&&s.root==wanted.stamp.root&&s.item==wanted.stamp.item&&
   s.physical_witness==wanted.stamp.physical_witness&&s.owner_epoch==wanted.stamp.owner_epoch&&
   s.binding_digest==wanted.stamp.binding_digest&&s.path_digest==wanted.stamp.path_digest;
 let prior=match old{
  JournalPrior::Fresh{stamp,never_attempted:true} if stamp==wanted.stamp=>Prior::NeverPublished,
  JournalPrior::Acknowledged{stamp,mask,receipt_generation} if same_item(stamp)&&
    receipt_generation==stamp.queue_generation&&receipt_generation<=wanted.stamp.queue_generation&&
    stamp.source_generation<=wanted.stamp.source_generation&&
    stamp.durable_policy_generation<=wanted.stamp.durable_policy_generation=>Prior::Known(mask),
  _=>Prior::Unknown
 };
 plan(prior,Some(wanted.mask))
}
// Actual record format is separate from configured compression icon. Current
// code uses compatible actual_mode=0 raw fallback, 2 Gzip, 4 seekable Zstd.
// Only a separately authenticated current Record may be described as observed.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]pub(super) enum ObservedCompression{Raw,Gzip,Zstd}
pub(super) fn observed_compression(record:&cloudsync_base::logical_object::Record)->Option<ObservedCompression>{
 use cloudsync_base::logical_object::{Layout,StreamMode};
 if record.version!=1{return None}
 match record.layout{
  Layout::CompatibleSingle|Layout::CompatiblePair{actual_mode:0}|Layout::LegacySingle{mode:StreamMode::Raw}=>Some(ObservedCompression::Raw),
  Layout::CompatiblePair{actual_mode:2}|Layout::LegacySingle{mode:StreamMode::Gzip}=>Some(ObservedCompression::Gzip),
  Layout::CompatiblePair{actual_mode:4}|Layout::LegacySingle{mode:StreamMode::Zstd}=>Some(ObservedCompression::Zstd),
  _=>None
 }
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn all_masks_positive_and_clear_hold(){
  for old in 0..16 {for next in 0..16{
   let a=Mask::checked(old).unwrap();let b=Mask::checked(next).unwrap();
   let expected=if old&!next!=0{Plan::HoldClear}else if old==next{Plan::NoChange}else{Plan::Publish(b)};
   assert_eq!(plan(Prior::Known(a),Some(b)),expected);
   assert_eq!(plan(Prior::Unknown,Some(b)),Plan::HoldUnknown);
  }}
  assert!(Mask::checked(16).is_none());assert_eq!(plan(Prior::NeverPublished,None),Plan::HoldUnknown);
 }
 #[test]fn durable_stamp_drift_and_revoke(){
  use std::cell::Cell;
  struct Owner(Cell<Option<Stamp>>);impl DurableEffectiveOwner for Owner{fn current(&self)->Option<Stamp>{self.0.get()}}
  let b=Binding::new("fixture","instance","root").unwrap();
  let p=Policy::new(b.clone(),Effective{compress:Compression::Zstd,..Effective::default()},vec![]).unwrap();
  let digest=ManagedWriteRecipe::policy_digest(&p).unwrap();
  let policy_digest=*blake3::Hash::from_hex(&digest).unwrap().as_bytes();
  let s=Stamp{root:[1;32],item:[2;32],physical_witness:[3;32],owner_epoch:[4;32],
      source_generation:1,source_digest:[5;32],binding_digest:*blake3::hash(&serde_json::to_vec(&b).unwrap()).as_bytes(),
      path_digest:*blake3::hash(b"a.bin").as_bytes(),durable_policy_generation:1,durable_policy_revision:0,policy_digest,queue_generation:1};
  let owner=Owner(Cell::new(Some(s)));
  let job=qualify(&owner,s,&p,&b,"a.bin",true,true).unwrap();
  assert!(job.current(&owner));assert_eq!(job.mask.bits(),Mask::COMPRESS|Mask::PREVIEW);
  assert!(qualify(&owner,s,&p,&b,"other.bin",true,true).is_none());
  for changed in [Stamp{source_generation:2,..s},Stamp{physical_witness:[9;32],..s},
      Stamp{durable_policy_generation:2,..s},Stamp{queue_generation:2,..s},Stamp{owner_epoch:[8;32],..s}]{
   owner.0.set(Some(changed));assert!(!job.current(&owner));assert!(qualify(&owner,s,&p,&b,"a.bin",true,true).is_none());
  }
  assert_eq!(plan_qualified(JournalPrior::Fresh{stamp:s,never_attempted:true},&job),Plan::Publish(job.mask));
  assert_eq!(plan_qualified(JournalPrior::Fresh{stamp:s,never_attempted:false},&job),Plan::HoldUnknown);
  assert_eq!(plan_qualified(JournalPrior::Acknowledged{stamp:Stamp{physical_witness:[9;32],..s},mask:job.mask,receipt_generation:1},&job),Plan::HoldUnknown);
  owner.0.set(None);assert!(!job.current(&owner));assert!(qualify(&owner,s,&p,&b,"a.bin",true,true).is_none());
 }
 #[test]fn combined_config_and_missing_key(){
  let b=Binding::new("fixture","instance","root").unwrap();
  let p=Policy::new(b.clone(),Effective{content_crypt:true,name:NameMode::Plain,compress:Compression::Zstd,pack:true,self_preview:true},vec![]).unwrap();
  let digest=ManagedWriteRecipe::policy_digest(&p).unwrap();
  assert_eq!(current_config(&p,&b,"a.bin",0,&digest,true,true).unwrap().bits(),15);
  assert!(current_config(&p,&b,"a.bin",0,&digest,true,false).is_none());
  assert!(current_config(&p,&b,"a.bin",1,&digest,true,true).is_none());
  assert!(current_config(&p,&b,"a.bin",0,"wrong",true,true).is_none());
  assert!(current_config(&p,&b,"a.bin",0,&digest,false,true).is_none());
  let foreign=Binding::new("fixture","instance","foreign").unwrap();
  assert!(current_config(&p,&foreign,"a.bin",0,&digest,true,true).is_none());
  let raw=Effective::default();assert_eq!(Mask::effective(raw,true).unwrap().bits(),0);
  let crypt_only=Effective{content_crypt:true,..raw};
  assert_eq!(Mask::effective(crypt_only,true).unwrap().bits(),Mask::CRYPT|Mask::PREVIEW);
 }
}

/// Property IDs are reserved for a future single qualified vector. These are
/// configuration glyphs, not CF availability/sync flags or a transform receipt.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ProcessorGlyph { pub property_id:u8,pub resource_id:u16 }
const GLYPHS:[ProcessorGlyph;4]=[
 ProcessorGlyph{property_id:3,resource_id:241},ProcessorGlyph{property_id:4,resource_id:242},
 ProcessorGlyph{property_id:5,resource_id:243},ProcessorGlyph{property_id:6,resource_id:244},
];
fn glyphs(mask:Mask)->Vec<ProcessorGlyph>{
 GLYPHS.iter().enumerate().filter_map(|(i,g)|(mask.bits()&(1u8<<i)!=0).then_some(*g)).collect()
}
/// Called only from LocalManagedRepository after its authenticated activation
/// read. Absence is UNKNOWN (not authorization to clear already-published IDs).
/// Be conservative until the stored record and active policy revision agree.
#[derive(Clone,Copy,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
pub struct VerifiedPolicyGlyphState{
 pub owner_scope:[u8;32],pub owner_epoch:[u8;32],pub logical_item:[u8;32],
 pub binding_digest:[u8;32],pub path_digest:[u8;32],
 pub catalog_generation:u64,pub catalog_digest:[u8;32],
 pub manifest_digest:[u8;32],pub source_digest:[u8;32],
 pub control_generation:u64,pub policy_revision:u64,pub policy_digest:[u8;32],
 pub mask:u8,
}
impl VerifiedPolicyGlyphState{
 pub(crate) fn valid(self)->bool{
  self.mask&!15==0&&self.catalog_generation>0&&self.control_generation>0&&self.policy_revision>0&&
  [self.owner_scope,self.owner_epoch,self.logical_item,self.binding_digest,self.path_digest,self.catalog_digest,
   self.manifest_digest,self.source_digest,self.policy_digest].into_iter().all(|v|v!=[0;32])
 }
 pub fn glyphs(self)->Vec<ProcessorGlyph>{Mask::checked(self.mask).map(glyphs).unwrap_or_default()}
}
// Detached current-item processor observation. Metadata only; no hydration,
// original content read or glyph dispatch. Requires a separately authenticated
// durable per-path activation pointer, never synthesized from global settings.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[doc(hidden)] pub enum ProcessorCompressionObserved{Raw,Gzip,Zstd}
#[derive(Clone,Debug,PartialEq,Eq)]
#[doc(hidden)] pub struct ProcessorCurrentOutcome{
 pub catalog_generation:u64,pub catalog_digest:String,pub logical_id:String,
 pub path:String,pub proposal_id:String,pub manifest_digest:String,
 pub source_digest:String,pub source_size:u64,pub record_policy_revision:u64,
 pub content_encrypted:bool,pub compression:ProcessorCompressionObserved,
 // The stream manifest does not prove the separate preview worker state.
 // Name/pack are not inferred from wire extensions or desired configuration.
 pub name_encryption:Option<bool>,pub packed:Option<bool>,pub preview_ready:Option<bool>
}
#[derive(Clone,Debug,PartialEq,Eq)]
#[doc(hidden)] pub struct ProcessorConfigWitness{
 pub current:ProcessorCurrentOutcome,pub config:cloudsync_base::processor_policy::Effective,
 pub policy_revision:u64,pub policy_digest:String,pub control_generation:u64,
 pub owner_scope:String,pub owner_epoch:String,
 pub record_matches_active_revision:bool
}
/// Evidence is obtained only via the actual authenticated repository reader.
/// These digests identify the current activation+catalog+immutable record, not
/// path-based guesses, UI defaults or a successful native publication receipt.
pub fn verified_policy_state(w:ProcessorConfigWitness,binding:&Binding,key_ready:bool)->Option<VerifiedPolicyGlyphState>{
 if !w.record_matches_active_revision||w.control_generation==0||w.policy_revision==0{return None}
 let parse=|v:&str|blake3::Hash::from_hex(v).ok().map(|h|*h.as_bytes());
 let o=VerifiedPolicyGlyphState{
  owner_scope:parse(&w.owner_scope)?,owner_epoch:parse(&w.owner_epoch)?,logical_item:parse(&w.current.logical_id)?,
  binding_digest:*blake3::hash(&serde_json::to_vec(binding).ok()?).as_bytes(),
  path_digest:*blake3::hash(w.current.path.as_bytes()).as_bytes(),
  catalog_generation:w.current.catalog_generation,catalog_digest:parse(&w.current.catalog_digest)?,
  manifest_digest:parse(&w.current.manifest_digest)?,source_digest:parse(&w.current.source_digest)?,
  control_generation:w.control_generation,policy_revision:w.policy_revision,policy_digest:parse(&w.policy_digest)?,
  mask:Mask::effective(w.config,key_ready)?.bits(),
 };
 o.valid().then_some(o)
}
pub(crate) fn glyphs_for_verified_config(w:ProcessorConfigWitness,binding:&Binding,key_ready:bool)->Option<Vec<ProcessorGlyph>>{
 Some(verified_policy_state(w,binding,key_ready)?.glyphs())
}
#[cfg(test)]mod glyph_mapping_tests{
 use super::*;
 use cloudsync_base::processor_policy::{Kind,Rule,Patch};
 #[test]fn per_path_effective_processor_glyphs_are_exact_and_unknown_is_not_empty(){
  let b=Binding::new("fixture","instance","root").unwrap();
  let p=Policy::new(b.clone(),Effective::default(),vec![
   Rule{kind:Kind::File,path:"docs/item.bin".into(),patch:Patch{content_crypt:Some(true),name:None,
    compress:Some(Compression::Zstd),pack:Some(true),self_preview:Some(true)}}
  ]).unwrap();
  let digest=ManagedWriteRecipe::policy_digest(&p).unwrap();
  let configured=current_config(&p,&b,"docs/item.bin",0,&digest,true,true).map(glyphs);
  assert_eq!(configured,Some(GLYPHS.to_vec()));
  assert_eq!(current_config(&p,&b,"docs/neighbor.bin",0,&digest,true,true).map(glyphs),Some(vec![]));
  assert_eq!(current_config(&p,&b,"docs/item.bin",0,&digest,true,false).map(glyphs),None);
  assert_eq!(current_config(&p,&b,"docs/item.bin",0,&digest,false,true).map(glyphs),None);
  assert_eq!(current_config(&p,&b,"docs/item.bin",1,&digest,true,true).map(glyphs),None);
  assert_eq!(current_config(&p,&b,"docs/item.bin",0,"wrong",true,true).map(glyphs),None);
  assert_eq!(glyphs(Mask::checked(0).unwrap()),vec![]);
  assert_eq!(glyphs(Mask::checked(5).unwrap()),vec![GLYPHS[0],GLYPHS[2]]);
  assert_eq!(plan(Prior::Known(Mask::checked(15).unwrap()),None),Plan::HoldUnknown);
 }
}
