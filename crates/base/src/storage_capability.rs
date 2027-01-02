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

/// Default per-directory single-file upload size limit (`LONG_MAX`): unlimited.
/// All current production storage drivers return this value.
pub const UNLIMITED_SINGLE_FILE_UPLOAD_BYTES: u64 = i64::MAX as u64;

/// Conservative safety margin subtracted from a finite driver single-file limit
/// when computing forced chunk part sizes (`4 KiB`).
pub const FORCED_CHUNK_SAFETY_MARGIN_BYTES: u64 = 4 * 1024;

/// Minimum allowed part size for mandatory forced chunking (`1 KiB`).
pub const MIN_FORCED_CHUNK_PART_BYTES: u64 = 1024;

/// Extract the normalized parent directory of a relative logical path without
/// leading or trailing slashes (`""` for root-level files).
pub fn parent_dir_of_rel_path(rel_path: &str) -> &str {
    let trimmed = rel_path.trim_matches('/');
    match trimmed.rsplit_once('/') {
        Some((parent, _)) => parent.trim_matches('/'),
        None => "",
    }
}

/// Typed fail-closed error returned when a storage directory reports a finite
/// single-file upload limit `<= file_bytes`, requiring mandatory forced chunking,
/// but the active upload route has no qualified split writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForcedSplitRouteUnqualified {
    pub path: String,
    pub file_bytes: u64,
    pub driver_max_bytes: u64,
}

impl std::fmt::Display for ForcedSplitRouteUnqualified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "mandatory per-directory forced chunking required for '{}' ({} bytes >= driver limit {} bytes), but this upload route has no qualified split writer",
            self.path, self.file_bytes, self.driver_max_bytes
        )
    }
}

impl std::error::Error for ForcedSplitRouteUnqualified {}

/// Per-directory single-file upload limit capability reported by storage drivers.
///
/// MUST be queried per target parent directory before upload — NEVER globally —
/// because virtual/aggregated directories may map to heterogeneous underlying
/// storage backends with different limits.
pub trait DirectoryUploadLimit {
    /// Query the maximum single-file upload size (in bytes) for `rel_dir`.
    /// Default implementation returns `UNLIMITED_SINGLE_FILE_UPLOAD_BYTES` (`LONG_MAX`).
    fn max_single_file_upload_bytes(&self, _rel_dir: &str) -> u64 {
        UNLIMITED_SINGLE_FILE_UPLOAD_BYTES
    }
}

/// Helper provider that always reports `UNLIMITED_SINGLE_FILE_UPLOAD_BYTES`.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnlimitedDirectoryUploadLimit;

impl DirectoryUploadLimit for UnlimitedDirectoryUploadLimit {}

/// Pure planning result for per-directory mandatory forced chunking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForcedChunkPlan {
    pub forced: bool,
    pub part_bytes: Option<u64>,
    pub threshold_bytes: Option<u64>,
    pub driver_max_bytes: u64,
}

/// Resolve whether an upload of `file_bytes` into a directory with single-file
/// limit `driver_max_bytes` requires mandatory forced chunking, and compute the
/// effective `(part_bytes, threshold_bytes)`.
///
/// Exact semantics:
/// - `driver_max_bytes >= UNLIMITED_SINGLE_FILE_UPLOAD_BYTES`: unlimited; pass
///   through `(user_part_bytes, user_threshold_bytes)` unchanged (`forced = false`).
/// - `driver_max_bytes < UNLIMITED_SINGLE_FILE_UPLOAD_BYTES`:
///   - `conservative_cap = driver_max_bytes - 4 KiB`.
///   - If `file_bytes >= driver_max_bytes`: `forced = true` (even when user split
///     is Off), failing closed if `conservative_cap < MIN_FORCED_CHUNK_PART_BYTES`.
///     `part_bytes = min(user_part_bytes, conservative_cap)`,
///     `threshold_bytes = min(user_threshold_bytes, driver_max_bytes - 1).max(part_bytes)`.
///   - If `file_bytes < driver_max_bytes`: `forced = false`. If user split is On,
///     clamp `part_bytes` to `conservative_cap` when valid (or fail closed if the
///     user chunk size itself reaches/exceeds `driver_max_bytes`).
pub fn resolve_forced_chunk_plan(
    file_bytes: u64,
    driver_max_bytes: u64,
    user_part_bytes: Option<u64>,
    user_threshold_bytes: Option<u64>,
) -> anyhow::Result<ForcedChunkPlan> {
    if driver_max_bytes >= UNLIMITED_SINGLE_FILE_UPLOAD_BYTES {
        return Ok(ForcedChunkPlan {
            forced: false,
            part_bytes: user_part_bytes,
            threshold_bytes: user_threshold_bytes,
            driver_max_bytes,
        });
    }

    let conservative_cap = driver_max_bytes.checked_sub(FORCED_CHUNK_SAFETY_MARGIN_BYTES);

    if file_bytes >= driver_max_bytes {
        let Some(cap) = conservative_cap.filter(|&c| c >= MIN_FORCED_CHUNK_PART_BYTES) else {
            anyhow::bail!(
                "driver single-file upload limit ({driver_max_bytes} bytes) is too small for mandatory forced chunking (minimum {} bytes)",
                FORCED_CHUNK_SAFETY_MARGIN_BYTES + MIN_FORCED_CHUNK_PART_BYTES
            );
        };
        let part = user_part_bytes.map_or(cap, |u| u.min(cap));
        anyhow::ensure!(
            part >= MIN_FORCED_CHUNK_PART_BYTES,
            "forced chunk part size ({part} bytes) is below minimum ({MIN_FORCED_CHUNK_PART_BYTES} bytes)"
        );
        let max_threshold = driver_max_bytes - 1;
        let threshold = user_threshold_bytes
            .map_or(max_threshold, |t| t.min(max_threshold))
            .max(part);
        return Ok(ForcedChunkPlan {
            forced: true,
            part_bytes: Some(part),
            threshold_bytes: Some(threshold),
            driver_max_bytes,
        });
    }

    if let Some(u) = user_part_bytes {
        if let Some(cap) = conservative_cap.filter(|&c| c >= MIN_FORCED_CHUNK_PART_BYTES) {
            let part = u.min(cap);
            anyhow::ensure!(
                part >= MIN_FORCED_CHUNK_PART_BYTES,
                "chunk part size ({part} bytes) is below minimum ({MIN_FORCED_CHUNK_PART_BYTES} bytes)"
            );
            let threshold = user_threshold_bytes.map(|t| t.max(part));
            Ok(ForcedChunkPlan {
                forced: false,
                part_bytes: Some(part),
                threshold_bytes: threshold,
                driver_max_bytes,
            })
        } else {
            anyhow::ensure!(
                u < driver_max_bytes,
                "configured chunk part size ({u} bytes) exceeds tiny driver single-file upload limit ({driver_max_bytes} bytes)"
            );
            Ok(ForcedChunkPlan {
                forced: false,
                part_bytes: Some(u),
                threshold_bytes: user_threshold_bytes,
                driver_max_bytes,
            })
        }
    } else {
        Ok(ForcedChunkPlan {
            forced: false,
            part_bytes: None,
            threshold_bytes: None,
            driver_max_bytes,
        })
    }
}

/// Preflight check for an unsplit upload route. Queries `limit_provider` for
/// the parent directory of `rel_path` and fails closed with
/// `ForcedSplitRouteUnqualified` if mandatory forced chunking is required.
pub fn preflight_unsplit_upload_limit(
    rel_path: &str,
    file_bytes: u64,
    limit_provider: &dyn DirectoryUploadLimit,
) -> anyhow::Result<ForcedChunkPlan> {
    preflight_unsplit_upload_limit_for_dir(
        parent_dir_of_rel_path(rel_path),
        rel_path,
        file_bytes,
        limit_provider,
    )
}

/// Preflight check for an unsplit upload route given an explicit parent
/// directory identifier `rel_dir` and display `path`.
pub fn preflight_unsplit_upload_limit_for_dir(
    rel_dir: &str,
    path: &str,
    file_bytes: u64,
    limit_provider: &dyn DirectoryUploadLimit,
) -> anyhow::Result<ForcedChunkPlan> {
    let driver_max = limit_provider.max_single_file_upload_bytes(rel_dir);
    let plan = resolve_forced_chunk_plan(file_bytes, driver_max, None, None)?;
    if plan.forced {
        return Err(ForcedSplitRouteUnqualified {
            path: path.to_owned(),
            file_bytes,
            driver_max_bytes: driver_max,
        }
        .into());
    }
    Ok(plan)
}

#[cfg(test)]
mod forced_chunk_tests {
    use super::*;

    struct DefaultDriver;
    impl DirectoryUploadLimit for DefaultDriver {}

    struct HeterogeneousDriver;
    impl DirectoryUploadLimit for HeterogeneousDriver {
        fn max_single_file_upload_bytes(&self, rel_dir: &str) -> u64 {
            match rel_dir.trim_matches('/') {
                "dir_a" => 1024 * 1024,
                "dir_b" => UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
                _ => UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
            }
        }
    }

    #[test]
    fn default_driver_returns_long_max_and_passes_through() -> anyhow::Result<()> {
        let driver = DefaultDriver;
        assert_eq!(
            driver.max_single_file_upload_bytes("any/sub/dir"),
            UNLIMITED_SINGLE_FILE_UPLOAD_BYTES
        );
        assert_eq!(UNLIMITED_SINGLE_FILE_UPLOAD_BYTES, i64::MAX as u64);

        let plan = resolve_forced_chunk_plan(
            10 * 1024 * 1024,
            driver.max_single_file_upload_bytes("any"),
            None,
            None,
        )?;
        assert_eq!(
            plan,
            ForcedChunkPlan {
                forced: false,
                part_bytes: None,
                threshold_bytes: None,
                driver_max_bytes: UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
            }
        );

        let plan_user = resolve_forced_chunk_plan(
            10 * 1024 * 1024,
            UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
            Some(4 * 1024 * 1024),
            Some(8 * 1024 * 1024),
        )?;
        assert_eq!(
            plan_user,
            ForcedChunkPlan {
                forced: false,
                part_bytes: Some(4 * 1024 * 1024),
                threshold_bytes: Some(8 * 1024 * 1024),
                driver_max_bytes: UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
            }
        );
        Ok(())
    }

    #[test]
    fn heterogeneous_per_directory_and_exact_boundary() -> anyhow::Result<()> {
        assert_eq!(parent_dir_of_rel_path("root.bin"), "");
        assert_eq!(parent_dir_of_rel_path("/root.bin"), "");
        assert_eq!(parent_dir_of_rel_path("dir_a/file.bin"), "dir_a");
        assert_eq!(parent_dir_of_rel_path("/dir_a/sub/file.bin"), "dir_a/sub");

        let driver = HeterogeneousDriver;
        let limit_a = driver.max_single_file_upload_bytes(parent_dir_of_rel_path("dir_a/f.bin"));
        let limit_b = driver.max_single_file_upload_bytes(parent_dir_of_rel_path("dir_b/f.bin"));
        assert_eq!(limit_a, 1024 * 1024);
        assert_eq!(limit_b, UNLIMITED_SINGLE_FILE_UPLOAD_BYTES);

        // Exact boundary: driver_max - 1 is NOT forced.
        let below = resolve_forced_chunk_plan(limit_a - 1, limit_a, None, None)?;
        assert!(!below.forced);
        assert_eq!(below.part_bytes, None);
        assert_eq!(below.threshold_bytes, None);

        // Exact boundary: driver_max IS forced with part = driver_max - 4096.
        let at_limit = resolve_forced_chunk_plan(limit_a, limit_a, None, None)?;
        assert!(at_limit.forced);
        assert_eq!(at_limit.part_bytes, Some(limit_a - FORCED_CHUNK_SAFETY_MARGIN_BYTES));
        assert_eq!(at_limit.threshold_bytes, Some(limit_a - 1));
        assert!(at_limit.threshold_bytes.unwrap() >= at_limit.part_bytes.unwrap());
        assert!(limit_a > at_limit.threshold_bytes.unwrap());

        // dir_b is unlimited for the same size.
        let unlimited = resolve_forced_chunk_plan(limit_a, limit_b, None, None)?;
        assert!(!unlimited.forced);
        assert_eq!(unlimited.part_bytes, None);

        // Unsplit preflight fails closed with ForcedSplitRouteUnqualified on dir_a, passes on dir_b.
        let err = preflight_unsplit_upload_limit("dir_a/f.bin", limit_a, &driver).unwrap_err();
        let typed = err.downcast_ref::<ForcedSplitRouteUnqualified>().expect("typed error");
        assert_eq!(typed.path, "dir_a/f.bin");
        assert_eq!(typed.file_bytes, limit_a);
        assert_eq!(typed.driver_max_bytes, limit_a);
        assert!(preflight_unsplit_upload_limit("dir_b/f.bin", limit_a, &driver).is_ok());
        Ok(())
    }

    #[test]
    fn user_chunk_size_clamped_to_min_with_driver_minus_4kib() -> anyhow::Result<()> {
        let driver_max = 1024 * 1024;
        let cap = driver_max - FORCED_CHUNK_SAFETY_MARGIN_BYTES;

        // user_small < driver_max - 4 KiB -> keep user_small
        let small = resolve_forced_chunk_plan(driver_max, driver_max, Some(256 * 1024), Some(512 * 1024))?;
        assert!(small.forced);
        assert_eq!(small.part_bytes, Some(256 * 1024));
        assert_eq!(small.threshold_bytes, Some(512 * 1024));

        // user_large > driver_max - 4 KiB -> clamp to driver_max - 4 KiB
        let large = resolve_forced_chunk_plan(driver_max, driver_max, Some(2 * 1024 * 1024), Some(4 * 1024 * 1024))?;
        assert!(large.forced);
        assert_eq!(large.part_bytes, Some(cap));
        assert_eq!(large.threshold_bytes, Some(driver_max - 1));

        // Below limit with user split ON also clamps oversized user part to conservative cap
        let below_clamped = resolve_forced_chunk_plan(driver_max - 1, driver_max, Some(2 * 1024 * 1024), Some(4 * 1024 * 1024))?;
        assert!(!below_clamped.forced);
        assert_eq!(below_clamped.part_bytes, Some(cap));
        assert_eq!(below_clamped.threshold_bytes, Some(4 * 1024 * 1024));
        Ok(())
    }

    #[test]
    fn tiny_limit_fails_closed() {
        let too_small = FORCED_CHUNK_SAFETY_MARGIN_BYTES + MIN_FORCED_CHUNK_PART_BYTES - 1;
        assert!(resolve_forced_chunk_plan(too_small, too_small, None, None).is_err());
        assert!(resolve_forced_chunk_plan(4096, 4096, None, None).is_err());
        assert!(resolve_forced_chunk_plan(100, 0, None, None).is_err());

        // Exact minimum valid limit succeeds.
        let min_valid = FORCED_CHUNK_SAFETY_MARGIN_BYTES + MIN_FORCED_CHUNK_PART_BYTES;
        let ok = resolve_forced_chunk_plan(min_valid, min_valid, None, None).unwrap();
        assert!(ok.forced);
        assert_eq!(ok.part_bytes, Some(MIN_FORCED_CHUNK_PART_BYTES));
        assert_eq!(ok.threshold_bytes, Some(min_valid - 1));
    }
}

/// One writable top-level directory inside the user's currently selected sync scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WritableScopeRoot {
    /// Relative remote path normalized to `/` separators (empty string `""` for workspace root).
    pub relative_path: String,
    /// True for a personal/private space (preferred over shared team folders).
    pub is_personal: bool,
}

/// Current selected sync scope supplied to `WorkspaceMetaPathAdvisor`.
///
/// The advisor operates strictly inside this authorized writable scope and never
/// writes outside unselected folders or performs network probing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceSyncScope {
    pub sync_root_writable: bool,
    pub writable_roots: Vec<WritableScopeRoot>,
    /// Optional common parent directory that is *both* authorized and writable.
    pub authorized_writable_common_parent: Option<String>,
}

fn join_workspace_meta_path(dir: &str) -> Option<String> {
    let candidate = if dir.is_empty() {
        crate::hybrid_policy_sync::WORKSPACE_META_DEFAULT_FILENAME.to_owned()
    } else {
        format!("{dir}/{}", crate::hybrid_policy_sync::WORKSPACE_META_DEFAULT_FILENAME)
    };
    crate::hybrid_policy_sync::validate_remote_meta_path(&candidate).ok()
}

/// Computes the deterministic default remote meta file path from `scope`:
/// 1. If the sync root itself is writable -> `_cloudsync-workspace_.txt`.
/// 2. If only 1 writable selected directory exists -> `<dir>/_cloudsync-workspace_.txt`.
/// 3. If multiple writable directories exist and at least one is personal -> first
///    personal directory in lexicographical order.
/// 4. Else if `authorized_writable_common_parent` is valid and actually encloses every
///    writable selected directory -> `<common_parent>/_cloudsync-workspace_.txt`.
/// 5. Else -> lexicographically first writable selected directory (order-independent
///    across devices selecting the same folders).
/// 6. If no writable directory is selected -> `None`.
pub fn recommend_workspace_meta_path_from_scope(scope: &WorkspaceSyncScope) -> Option<String> {
    if scope.sync_root_writable {
        return join_workspace_meta_path("");
    }
    let mut normalized: std::collections::BTreeMap<String, bool> = std::collections::BTreeMap::new();
    for entry in &scope.writable_roots {
        if let Ok(path) = crate::hybrid_policy_sync::normalize_dir_path(&entry.relative_path) {
            normalized
                .entry(path)
                .and_modify(|personal| *personal |= entry.is_personal)
                .or_insert(entry.is_personal);
        }
    }
    if normalized.is_empty() {
        return None;
    }
    if normalized.len() == 1 {
        let only = normalized.keys().next()?;
        return join_workspace_meta_path(only);
    }
    if let Some((personal, _)) = normalized.iter().find(|(_, is_personal)| **is_personal) {
        return join_workspace_meta_path(personal);
    }
    if let Some(raw_lca) = scope.authorized_writable_common_parent.as_deref() {
        if let Ok(lca) = crate::hybrid_policy_sync::normalize_dir_path(raw_lca) {
            let covers_all = normalized.keys().all(|p| {
                lca.is_empty()
                    || p == &lca
                    || p.strip_prefix(&lca).is_some_and(|rest| rest.starts_with('/'))
            });
            if covers_all {
                return join_workspace_meta_path(&lca);
            }
        }
    }
    let first = normalized.keys().next()?;
    join_workspace_meta_path(first)
}

/// Thin driver capability interface recommending a default writable relative
/// path for the optional workspace-level policy meta file based on the current
/// selected sync scope. Drivers stay thin; path validation and fallback order
/// live here in `cloudsync-base`.
pub trait WorkspaceMetaPathAdvisor {
    fn recommend_workspace_meta_path(&self, scope: &WorkspaceSyncScope) -> Option<String> {
        recommend_workspace_meta_path_from_scope(scope)
    }
}

/// Default advisor suitable for backends whose sync root is directly writable
/// or whose scope metadata is supplied directly in `WorkspaceSyncScope`.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultWorkspaceMetaPathAdvisor;

impl WorkspaceMetaPathAdvisor for DefaultWorkspaceMetaPathAdvisor {}

#[cfg(test)]
mod workspace_meta_path_advisor_tests {
    use super::*;

    fn root(path: &str, is_personal: bool) -> WritableScopeRoot {
        WritableScopeRoot {
            relative_path: path.to_owned(),
            is_personal,
        }
    }

    #[test]
    fn recommends_root_when_sync_root_is_writable() {
        let advisor = DefaultWorkspaceMetaPathAdvisor;
        let scope = WorkspaceSyncScope {
            sync_root_writable: true,
            writable_roots: vec![root("Team", false)],
            authorized_writable_common_parent: None,
        };
        assert_eq!(
            advisor.recommend_workspace_meta_path(&scope).as_deref(),
            Some("_cloudsync-workspace_.txt")
        );
    }

    #[test]
    fn recommends_single_selected_subfolder_normalized_to_slash() {
        let advisor = DefaultWorkspaceMetaPathAdvisor;
        let scope = WorkspaceSyncScope {
            sync_root_writable: false,
            writable_roots: vec![root(r"Documents\Sync", false)],
            authorized_writable_common_parent: None,
        };
        assert_eq!(
            advisor.recommend_workspace_meta_path(&scope).as_deref(),
            Some("Documents/Sync/_cloudsync-workspace_.txt")
        );
    }

    #[test]
    fn prefers_personal_space_over_team_folders_regardless_of_order() {
        let advisor = DefaultWorkspaceMetaPathAdvisor;
        let scope = WorkspaceSyncScope {
            sync_root_writable: false,
            writable_roots: vec![
                root("AlphaTeam", false),
                root("Personal", true),
                root("MoeTeam", false),
            ],
            authorized_writable_common_parent: None,
        };
        assert_eq!(
            advisor.recommend_workspace_meta_path(&scope).as_deref(),
            Some("Personal/_cloudsync-workspace_.txt")
        );
    }

    #[test]
    fn uses_authorized_common_parent_only_when_it_encloses_all_roots() {
        let advisor = DefaultWorkspaceMetaPathAdvisor;
        let valid_lca = WorkspaceSyncScope {
            sync_root_writable: false,
            writable_roots: vec![root("Dept/TeamA", false), root("Dept/TeamB", false)],
            authorized_writable_common_parent: Some("Dept".into()),
        };
        assert_eq!(
            advisor.recommend_workspace_meta_path(&valid_lca).as_deref(),
            Some("Dept/_cloudsync-workspace_.txt")
        );

        let fake_lca = WorkspaceSyncScope {
            sync_root_writable: false,
            writable_roots: vec![root("Dept/TeamA", false), root("Other/TeamB", false)],
            authorized_writable_common_parent: Some("Dept".into()),
        };
        // Rejects non-enclosing LCA and falls back to lexicographically first writable root.
        assert_eq!(
            advisor.recommend_workspace_meta_path(&fake_lca).as_deref(),
            Some("Dept/TeamA/_cloudsync-workspace_.txt")
        );
    }

    #[test]
    fn deterministic_lex_first_and_none_when_all_read_only() {
        let advisor = DefaultWorkspaceMetaPathAdvisor;
        let s1 = WorkspaceSyncScope {
            sync_root_writable: false,
            writable_roots: vec![root("Zebra", false), root("MoeTeam", false)],
            authorized_writable_common_parent: None,
        };
        let s2 = WorkspaceSyncScope {
            sync_root_writable: false,
            writable_roots: vec![root("MoeTeam", false), root("Zebra", false)],
            authorized_writable_common_parent: None,
        };
        assert_eq!(
            advisor.recommend_workspace_meta_path(&s1),
            Some("MoeTeam/_cloudsync-workspace_.txt".into())
        );
        assert_eq!(
            advisor.recommend_workspace_meta_path(&s1),
            advisor.recommend_workspace_meta_path(&s2)
        );
        assert_eq!(
            advisor.recommend_workspace_meta_path(&WorkspaceSyncScope::default()),
            None
        );
    }
}
