 //! Distinct conditional-write capability evidence. A protocol/library claim is
 //! insufficient; bind measurements to one exact configured endpoint identity.
 //! No real provider capability is enabled by default.
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub struct NativeObservation{pub scope:[u8;32],pub multipart_part:Option<u64>,
  pub writer_successes:u8,pub loser_precondition_failed:bool,pub repeat_loser_rejected:bool,
  pub winner_readback_exact:bool,pub wire_condition_seen:bool,pub cleanup_verified:bool,
  pub object_bytes:u64,
 }
 impl NativeObservation{
  fn proves(self)->bool{self.writer_successes==1&&self.loser_precondition_failed&&self.repeat_loser_rejected&&self.winner_readback_exact&&self.wire_condition_seen&&self.cleanup_verified&&self.object_bytes>0}
 }
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub struct CoordinatorObservation{pub scope:[u8;32],
  pub independent_authority:bool,pub unique_allocations:bool,pub verified_complete_pair:bool,
  pub exactly_one_current:bool,pub loser_preserved:bool,pub stale_fenced:bool,pub unauthorized_rejected:bool,
  pub max_verified_logical:u64,pub max_verified_stored:u64,
 }
 impl CoordinatorObservation{
  fn proves(self)->bool{self.independent_authority&&self.unique_allocations&&self.verified_complete_pair&&self.exactly_one_current&&self.loser_preserved&&self.stale_fenced&&self.unauthorized_rejected&&self.max_verified_logical>0&&self.max_verified_stored>0}
 }
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]struct MultipartProof{part:u64,max_object:u64}
 #[derive(Clone,Debug,Default)]
 pub struct Capabilities{scope:Option<String>,single_limit:Option<u64>,multipart:Option<MultipartProof>,coordinator_limit:Option<(u64,u64)>}
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub enum WritePlan{NativeSinglePut,NativeMultipart,CoordinatedUnique,Refused(Refusal)}
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub enum Refusal{UnknownEndpoint,InvalidLimits,NoVerifiedConditionalMethod}
#[derive(Clone,Debug,PartialEq,Eq)]pub enum TransactionPlan{Native(Vec<WritePlan>),CoordinatedUnique,Refused(Refusal)}
 fn valid_scope(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())}
 impl Capabilities{
  /// The caller must use observations produced by an authorized isolated probe
  /// against the exact endpoint/configuration. This is not a remote proof protocol.
  pub fn measured(scope:&str,single:Option<NativeObservation>,multipart:Option<(u64,NativeObservation)>,coordinated:Option<CoordinatorObservation>)->Self{
   if !valid_scope(scope){return Self::default()}let Ok(scope_hash)=blake3::Hash::from_hex(scope)else{return Self::default()};let scope_hash=*scope_hash.as_bytes();
   let single_limit=single.filter(|x|x.scope==scope_hash&&x.multipart_part.is_none()&&x.proves()).map(|x|x.object_bytes);
   let multipart=multipart.filter(|(part,x)|x.scope==scope_hash&&x.multipart_part==Some(*part)&&x.proves()&&*part>0&&x.object_bytes>*part).map(|(part,x)|MultipartProof{part,max_object:x.object_bytes});
   let coordinator_limit=coordinated.filter(|x|x.scope==scope_hash&&x.proves()).map(|x|(x.max_verified_logical,x.max_verified_stored));
   Self{scope:Some(scope.to_owned()),single_limit,multipart,coordinator_limit}
  }
  pub fn single_limit(&self)->Option<u64>{self.single_limit}
  pub fn multipart_limit(&self)->Option<(u64,u64)>{self.multipart.map(|p|(p.part,p.max_object))}
  /// Respect the configured multipart threshold and memory budget. Never silently
  /// promote a large write to single PUT, or translate a coordinator path into a
  /// native immutable-capability boolean.
  pub fn plan(&self,scope:&str,object:u64,logical:u64,part:u64,concurrency:u64,max_buffer:u64)->WritePlan{
   if self.scope.as_deref()!=Some(scope){return WritePlan::Refused(Refusal::UnknownEndpoint)}
   if part==0||concurrency==0||max_buffer==0||part.checked_mul(concurrency).is_none_or(|n|n>max_buffer){return WritePlan::Refused(Refusal::InvalidLimits)}
   if object<=part&&object<=max_buffer&&self.single_limit.is_some_and(|max|object<=max){return WritePlan::NativeSinglePut}
   if object>part&&self.multipart.is_some_and(|p|p.part==part&&object<=p.max_object){return WritePlan::NativeMultipart}
   if self.coordinator_limit.is_some_and(|(max_logical,max_stored)|logical<=max_logical&&object<=max_stored){return WritePlan::CoordinatedUnique}
   WritePlan::Refused(Refusal::NoVerifiedConditionalMethod)
  }
  /// A pair/pack publication uses one authority for the entire transaction. The
  /// final authenticated manifest must itself use a proven conditional single
  /// PUT; never mix an unverified data write with a native manifest CAS.
  pub fn plan_transaction(&self,scope:&str,objects:&[u64],manifest:u64,logical:u64,part:u64,concurrency:u64,max_buffer:u64)->TransactionPlan{
   if objects.is_empty()||manifest==0{return TransactionPlan::Refused(Refusal::InvalidLimits)}
   let manifest_plan=self.plan(scope,manifest,logical,part,concurrency,max_buffer);
   if let WritePlan::Refused(r @ (Refusal::UnknownEndpoint|Refusal::InvalidLimits))=manifest_plan{return TransactionPlan::Refused(r)}
   let plans:Vec<_>=objects.iter().map(|&n|self.plan(scope,n,logical,part,concurrency,max_buffer)).collect();
   if manifest_plan==WritePlan::NativeSinglePut&&plans.iter().all(|p|matches!(p,WritePlan::NativeSinglePut|WritePlan::NativeMultipart)){return TransactionPlan::Native(plans)}
   if self.coordinator_limit.is_some_and(|(max_logical,max_stored)|logical<=max_logical&&manifest<=max_stored&&objects.iter().all(|&n|n<=max_stored)){return TransactionPlan::CoordinatedUnique}
   TransactionPlan::Refused(Refusal::NoVerifiedConditionalMethod)
  }
 }
 #[cfg(test)]
 mod tests{
  use super::*;
  const M:u64=1024*1024;
  fn id(n:u8)->String{blake3::hash(&[n]).to_hex().to_string()}
  fn observed(scope:&str,size:u64,part:Option<u64>)->NativeObservation{NativeObservation{scope:*blake3::Hash::from_hex(scope).unwrap().as_bytes(),multipart_part:part,writer_successes:1,loser_precondition_failed:true,repeat_loser_rejected:true,winner_readback_exact:true,wire_condition_seen:true,cleanup_verified:true,object_bytes:size}}
  #[test]fn standard_service_small_pass_mpu_double_success_is_not_proof(){
   let scope=id(1);let mut red=observed(&scope,12*M+13,Some(5*M));red.writer_successes=2;red.loser_precondition_failed=false;red.repeat_loser_rejected=false;
   let caps=Capabilities::measured(&scope,Some(observed(&scope,5*M,None)),Some((5*M,red)),None);
   assert_eq!(caps.single_limit(),Some(5*M));assert_eq!(caps.multipart_limit(),None);
   assert_eq!(caps.plan(&scope,4*M,4*M,5*M,3,32*M),WritePlan::NativeSinglePut);
   assert_eq!(caps.plan(&scope,12*M+13,12*M+13,5*M,3,32*M),WritePlan::Refused(Refusal::NoVerifiedConditionalMethod));
   assert_eq!(caps.plan(&scope,12*M,12*M,16*M,1,32*M),WritePlan::Refused(Refusal::NoVerifiedConditionalMethod));
   assert_eq!(caps.plan(&id(2),4*M,4*M,5*M,1,32*M),WritePlan::Refused(Refusal::UnknownEndpoint));
   assert_eq!(Capabilities::default().plan(&scope,4*M,4*M,5*M,1,32*M),WritePlan::Refused(Refusal::UnknownEndpoint));let mismatched=Capabilities::measured(&id(2),Some(observed(&scope,5*M,None)),None,None);assert_eq!(mismatched.single_limit(),None);
  }
  #[test]fn exact_mpu_proof_scope_and_memory_limits(){
   let scope=id(3);let caps=Capabilities::measured(&scope,Some(observed(&scope,5*M,None)),Some((5*M,observed(&scope,12*M+13,Some(5*M)))),None);
   assert_eq!(caps.plan(&scope,12*M+13,12*M+13,5*M,3,32*M),WritePlan::NativeMultipart);
   assert_eq!(caps.plan(&scope,12*M+13,12*M+13,8*M,3,32*M),WritePlan::Refused(Refusal::NoVerifiedConditionalMethod));
   assert_eq!(caps.plan(&scope,12*M+14,12*M+14,5*M,3,32*M),WritePlan::Refused(Refusal::NoVerifiedConditionalMethod));
   assert_eq!(caps.plan(&scope,12*M,12*M,5*M,8,32*M),WritePlan::Refused(Refusal::InvalidLimits));
   let mut weak=observed(&scope,12*M+13,Some(5*M));weak.wire_condition_seen=false;assert_eq!(Capabilities::measured(&scope,None,Some((5*M,weak)),None).multipart_limit(),None);
  }
  #[test]fn coordinated_path_requires_all_independent_evidence(){
   let scope=id(4);let proof=CoordinatorObservation{scope:*blake3::Hash::from_hex(&scope).unwrap().as_bytes(),independent_authority:true,unique_allocations:true,verified_complete_pair:true,exactly_one_current:true,loser_preserved:true,stale_fenced:true,unauthorized_rejected:true,max_verified_logical:32*M,max_verified_stored:24*M};
   let c=Capabilities::measured(&scope,None,None,Some(proof));assert_eq!(c.plan(&scope,24*M,24*M,5*M,2,32*M),WritePlan::CoordinatedUnique);assert_eq!(c.plan_transaction(&scope,&[24*M,1024],4096,24*M,5*M,2,32*M),TransactionPlan::CoordinatedUnique);assert_eq!(c.plan_transaction(&scope,&[1024,1024],4096,33*M,5*M,2,32*M),TransactionPlan::Refused(Refusal::NoVerifiedConditionalMethod));
   let mut red=proof;red.verified_complete_pair=false;assert_eq!(Capabilities::measured(&scope,None,None,Some(red)).plan(&scope,24*M,24*M,5*M,2,32*M),WritePlan::Refused(Refusal::NoVerifiedConditionalMethod));
  }
 }

/// Adapter advertises a native namespace primitive only, not conditional
/// replacement or commit receipt. An unavailable/unknown primitive cannot
/// be silently promoted into a copy-delete workflow by the planner.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum NativeMoveAvailability{Advertised,Unsupported,Unknown}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum RemoteCopyRoute{NativeServerSide,ConditionalStream,Unqualified}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum NamespaceMutationHold{NativeMoveUnavailable,GroupedTransactionUnqualified,RemoteCopyUnqualified}
impl std::fmt::Display for NamespaceMutationHold{
 fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
  f.write_str(match self{
   Self::NativeMoveUnavailable=>"native move unsupported or unqualified; source and destination preserved",
   Self::GroupedTransactionUnqualified=>"grouped namespace transaction unqualified; source and destination preserved",
   Self::RemoteCopyUnqualified=>"remote copy unsupported or unqualified without full-file spool; source and destination preserved",
  })
 }
}
impl std::error::Error for NamespaceMutationHold{}
pub fn preflight_native_move(capability:NativeMoveAvailability)->Result<(),NamespaceMutationHold>{
 match capability{NativeMoveAvailability::Advertised=>Ok(()),_=>Err(NamespaceMutationHold::NativeMoveUnavailable)}
}
pub fn preflight_remote_copy(route:RemoteCopyRoute)->Result<RemoteCopyRoute,NamespaceMutationHold>{
 match route{RemoteCopyRoute::Unqualified=>Err(NamespaceMutationHold::RemoteCopyUnqualified),other=>Ok(other)}
}
pub fn preflight_namespace_group(objects:usize,prior_exact_single_or_absent:bool)->Result<(),NamespaceMutationHold>{
 if objects==1&&prior_exact_single_or_absent{Ok(())}else{Err(NamespaceMutationHold::GroupedTransactionUnqualified)}
}

/// Compatibility adapters may project a positive absence into Option, but
/// must not turn other provider listing errors into an empty directory.
pub fn observed_directory_listing<T,E>(result:Result<T,E>,is_not_found:impl FnOnce(&E)->bool)->Result<Option<T>,E>{
 match result{Ok(entries)=>Ok(Some(entries)),Err(e)if is_not_found(&e)=>Ok(None),Err(e)=>Err(e)}
}

/// Classification of the input source feeding an upload route.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum UploadSourceKind{
 /// Bound, verifiable local file handle that can be re-read without creating
 /// a second full-file copy (e.g. Direct sync `StableUploadSource` or VFS).
 ReusableLocalFile,
 /// Single-pass network or pipe stream (e.g. Serve HTTP PUT/POST body).
 OneShotStream,
}

/// Whether the provider transport requires an exact wire length up front.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum UploadLengthRequirement{
 ExactLengthRequired,
 ChunkedOrUnknownSupported,
 BoundedInMemoryChunksOnly,
}

/// Whether a provider's conditional create/replace + receipt semantics are
/// actually provable on the wire. Never fabricate conditional rename success.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ConditionalPublishAuthority{
 QualifiedAtomicCreate,
 QualifiedAtomicReplace,
 HoldUnprovable(&'static str),
}

/// Multipart / streaming upload primitive advertised by a storage backend.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum UploadMultipartCapability{
 NativeMultipart,
 BoundedSinglePassPut,
 PerPartMemoryChunks,
 Unsupported,
}

/// Shared, static-dispatch upload capability descriptor for storage providers
/// and Serve/Direct/VFS routes. Providers report factual capabilities; the
/// shared middle layer enforces no-spool and HOLD gates.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ProviderUploadCapabilities{
 pub provider:&'static str,
 pub reusable_source_no_spool:bool,
 pub one_shot_known_length_crypt_only:bool,
 pub one_shot_unknown_length_compress:bool,
 pub length_requirement:UploadLengthRequirement,
 pub multipart:UploadMultipartCapability,
 pub conditional_create:ConditionalPublishAuthority,
 pub conditional_replace:ConditionalPublishAuthority,
 pub requires_protocol_legacy_hash:bool,
 pub direct_wire_qualified:bool,
 pub notes:&'static str,
}

impl ProviderUploadCapabilities{
 pub const fn can_stream_one_shot_crypt(&self,known_logical_len:Option<u64>)->Result<(),&'static str>{
  if !self.one_shot_known_length_crypt_only{
   return Err("provider is not qualified for single-pass one-shot crypt streaming");
  }
  if matches!(self.length_requirement,UploadLengthRequirement::ExactLengthRequired)&&known_logical_len.is_none(){
   return Err("provider requires exact Content-Length for single-pass crypt streaming");
  }
  Ok(())
 }

 pub const fn can_stream_one_shot_compress(&self,known_wire_len:Option<u64>)->Result<(),&'static str>{
  if !self.one_shot_unknown_length_compress&&known_wire_len.is_none(){
   return Err("unknown-length compression is gated on verified chunked/safe publish capability; HOLD");
  }
  if known_wire_len.is_some()&&self.one_shot_known_length_crypt_only{
   return Ok(());
  }
  if self.one_shot_unknown_length_compress{Ok(())}else{Err("provider is not qualified for single-pass one-shot compression streaming")}
 }

 pub const fn require_conditional_create(&self)->Result<(),&'static str>{
  match self.conditional_create{
   ConditionalPublishAuthority::QualifiedAtomicCreate|ConditionalPublishAuthority::QualifiedAtomicReplace=>Ok(()),
   ConditionalPublishAuthority::HoldUnprovable(reason)=>Err(reason),
  }
 }

 pub const fn require_conditional_replace(&self)->Result<(),&'static str>{
  match self.conditional_replace{
   ConditionalPublishAuthority::QualifiedAtomicReplace=>Ok(()),
   ConditionalPublishAuthority::QualifiedAtomicCreate=>Err("only fresh conditional create is qualified; conditional replace is HOLD"),
   ConditionalPublishAuthority::HoldUnprovable(reason)=>Err(reason),
  }
 }
}

/// Audited capability descriptor for WPS 365 SDK routes (OUT-22).
pub const fn wps_sdk_upload_capabilities()->ProviderUploadCapabilities{
 ProviderUploadCapabilities{
  provider:"wps",
  reusable_source_no_spool:true,
  one_shot_known_length_crypt_only:false,
  one_shot_unknown_length_compress:false,
  length_requirement:UploadLengthRequirement::ExactLengthRequired,
  multipart:UploadMultipartCapability::PerPartMemoryChunks,
  conditional_create:ConditionalPublishAuthority::HoldUnprovable("WPS lacks atomic conditional move/CAS; HOLD"),
  conditional_replace:ConditionalPublishAuthority::HoldUnprovable("WPS lacks atomic conditional replace/CAS; HOLD"),
  requires_protocol_legacy_hash:true,
  direct_wire_qualified:false,
  notes:"WPS protocol-required SHA/MD only where mandated; per-part chunks are bounded memory; conditional CAS is HOLD",
 }
}

/// Audited capability descriptor for OpenList/rclone split routes (OUT-22).
pub const fn openlist_rclone_split_capabilities()->ProviderUploadCapabilities{
 ProviderUploadCapabilities{
  provider:"openlist_rclone_split",
  reusable_source_no_spool:true,
  one_shot_known_length_crypt_only:false,
  one_shot_unknown_length_compress:false,
  length_requirement:UploadLengthRequirement::BoundedInMemoryChunksOnly,
  multipart:UploadMultipartCapability::PerPartMemoryChunks,
  conditional_create:ConditionalPublishAuthority::HoldUnprovable("multi-object split publication requires typed intent/head CAS; generic rename is insufficient"),
  conditional_replace:ConditionalPublishAuthority::HoldUnprovable("multi-object split replacement requires typed intent/head CAS"),
  requires_protocol_legacy_hash:false,
  direct_wire_qualified:false,
  notes:"Bounded per-part publication from reusable source or sealed leaf without full aggregate part spool",
 }
}
#[cfg(test)]mod shared_namespace_tests{
 use super::*;
 #[test]fn actual_source_predecessor_and_no_parent_mutation_on_hold()->anyhow::Result<()>{
  let root=tempfile::tempdir()?;let src=root.path().join("source");let old=root.path().join("old");let parent=root.path().join("new-parent");
  std::fs::write(&src,b"source exact")?;std::fs::write(&old,b"old exact")?;
  for cap in [NativeMoveAvailability::Unsupported,NativeMoveAvailability::Unknown]{
   let guarded=(||->anyhow::Result<()>{preflight_native_move(cap)?;std::fs::create_dir(&parent)?;std::fs::rename(&src,&old)?;Ok(())})();
   assert!(matches!(guarded.unwrap_err().downcast_ref::<NamespaceMutationHold>(),Some(NamespaceMutationHold::NativeMoveUnavailable)));
   assert!(!parent.exists());assert_eq!(std::fs::read(&src)?,b"source exact");assert_eq!(std::fs::read(&old)?,b"old exact");
  }
  for (objects,prior) in [(2,true),(1,false),(3,false)]{
   let guarded=(||->anyhow::Result<()>{preflight_namespace_group(objects,prior)?;std::fs::remove_file(&old)?;Ok(())})();
   assert!(matches!(guarded.unwrap_err().downcast_ref::<NamespaceMutationHold>(),Some(NamespaceMutationHold::GroupedTransactionUnqualified)));
   assert_eq!(std::fs::read(&src)?,b"source exact");assert_eq!(std::fs::read(&old)?,b"old exact");
  }
  // An injected provider IO failure is propagated before any write/remove.
  let guarded=(||->anyhow::Result<()>{let listed=observed_directory_listing::<Vec<String>,_>(Err(std::io::Error::other("list temporarily unavailable")),|e|e.kind()==std::io::ErrorKind::NotFound)?;if listed.is_none(){std::fs::remove_file(&old)?}Ok(())})();
  assert!(guarded.is_err());assert_eq!(std::fs::read(&old)?,b"old exact");
  assert!(observed_directory_listing::<Vec<String>,_>(Err(std::io::Error::from(std::io::ErrorKind::NotFound)),|e|e.kind()==std::io::ErrorKind::NotFound)?.is_none());
  let final_path=root.path().join("native-moved");preflight_native_move(NativeMoveAvailability::Advertised)?;preflight_namespace_group(1,true)?;std::fs::rename(&src,&final_path)?;
  assert!(!src.exists());assert_eq!(std::fs::read(final_path)?,b"source exact");assert_eq!(std::fs::read(&old)?,b"old exact");Ok(())
 }
 #[test]fn provider_upload_capabilities_enforce_exact_length_and_hold_gates(){
  let wps=wps_sdk_upload_capabilities();
  assert!(wps.reusable_source_no_spool&&wps.requires_protocol_legacy_hash&&!wps.direct_wire_qualified);
  assert!(wps.can_stream_one_shot_crypt(Some(1024)).is_err());
  assert!(wps.require_conditional_create().is_err());
  assert!(wps.require_conditional_replace().is_err());
  let split=openlist_rclone_split_capabilities();
  assert!(split.reusable_source_no_spool&&!split.requires_protocol_legacy_hash);
  assert_eq!(split.length_requirement,UploadLengthRequirement::BoundedInMemoryChunksOnly);
  assert!(split.require_conditional_create().is_err());
  let webdav_like=ProviderUploadCapabilities{
   provider:"webdav",reusable_source_no_spool:true,one_shot_known_length_crypt_only:true,
   one_shot_unknown_length_compress:false,length_requirement:UploadLengthRequirement::ExactLengthRequired,
   multipart:UploadMultipartCapability::BoundedSinglePassPut,
   conditional_create:ConditionalPublishAuthority::QualifiedAtomicCreate,
   conditional_replace:ConditionalPublishAuthority::HoldUnprovable("unqualified"),
   requires_protocol_legacy_hash:false,direct_wire_qualified:true,notes:"",
  };
  assert!(webdav_like.can_stream_one_shot_crypt(Some(4096)).is_ok());
  assert!(webdav_like.can_stream_one_shot_crypt(None).is_err());
  assert!(webdav_like.can_stream_one_shot_compress(None).is_err());
  assert!(webdav_like.require_conditional_create().is_ok());
  assert!(webdav_like.require_conditional_replace().is_err());
 }
}
