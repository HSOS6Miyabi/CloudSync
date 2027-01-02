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
}
