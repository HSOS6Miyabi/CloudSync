//! Immutable processor-family authority stored in shared state.db.
//! The serialized family enum lives in processor_family (config+registry).
//! Enrollment is a separate explicit fresh-owner path; runtime load never
//! creates rows, defaults old/missing records, or infers family from driver.
use cloudsync_base::processor_family::ProcessorFamily;
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension,params};
use serde::{Serialize,Deserialize};
#[cfg(windows)]
#[path="standalone_local_processor.rs"]
mod standalone_local_processor;
#[cfg(windows)]
#[doc(hidden)] pub use standalone_local_processor::StandaloneLocalProcessorOwner;
const MODULE:&str="processor_family";
// Version 1 stored legacy short registry IDs. It is *not* sufficient for
// new immutable ownership. Never alter or recreate such a row implicitly.
const VERSION:i64=2;
/// The same owner gate accepts either a transport Config or a native role.
/// Only canonical nonsecret destination facts are hashed; listener addresses
/// and rotating auth credentials are not server identity.
struct ProcessorRouteSpec{family:ProcessorFamily,scope:String,creation_checksum_seed:Option<cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility>}
impl ProcessorRouteSpec{
 fn config(config:&cloudsync_store::remote_store::Config)->Result<Self>{
  let destination=config.destination_fingerprint()?;
  let scope=if config.processor_family==ProcessorFamily::Restic{
   // Repository format is immutable processor authority, not a different
   // storage transport. Preserve the exact CloudSync destination fingerprint.
   let format=config.require_restic_repository_format()?;
   blake3::hash(&serde_json::to_vec(&("CS/restic-family-repository-format/v1",destination,format))?).to_hex().to_string()
  }else{destination};
  Ok(Self{family:config.processor_family,scope,creation_checksum_seed:config.cloudsync_checksum_compatibility_seed})
 }
 /// Scope of a Restic workspace registered before the repository format became
 /// part of it: the destination alone.
 fn restic_without_format(config:&cloudsync_store::remote_store::Config)->Result<Self>{
  config.require_processor_family(ProcessorFamily::Restic)?;
  Ok(Self{family:ProcessorFamily::Restic,scope:config.destination_fingerprint()?,creation_checksum_seed:None})
 }
 fn native_client(endpoint:&str)->Result<Self>{
  let url=reqwest::Url::parse(endpoint)?;
  ensure!(matches!(url.scheme(),"http"|"https")&&url.host_str().is_some()&&url.username().is_empty()&&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),"invalid native client endpoint");
  let endpoint=url.as_str().trim_end_matches('/');
  Ok(Self{family:ProcessorFamily::CloudSync,scope:blake3::hash(&serde_json::to_vec(&("native-client-v1",endpoint))?).to_hex().to_string(),creation_checksum_seed:None})
 }
 fn native_server()->Result<Self>{Ok(Self{family:ProcessorFamily::CloudSync,scope:blake3::hash(&serde_json::to_vec(&("native-exclusive-server-v1",))?).to_hex().to_string(),creation_checksum_seed:None})}
 fn require_family(&self,family:ProcessorFamily)->Result<()>{ensure!(self.family==family,"processor route family mismatch");Ok(())}
}

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FamilyOwnerBinding{
 owner_id:String,
 root_native:String,
 state_native:String,
 root_full_native:String,
 state_full_native:String,
 destination_scope:String,
 #[serde(default,skip_serializing_if="Option::is_none")] creation_checksum_seed:Option<cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility>,
}
impl FamilyOwnerBinding{
 // Product adapter must supply actual checked registration or explicitly
 // enrolled standalone owner; no public construction from user JSON/flags.
 fn from_verified_owner(owner_id:&str,root_native:&str,state_native:&str,destination_scope:&str)->Result<Self>{
  ensure!([owner_id,root_native,state_native].iter().all(|v|!v.is_empty()&&v.len()<=512&&!v.chars().any(char::is_control)),"invalid processor owner binding");
  ensure!(destination_scope.len()==64&&destination_scope.bytes().all(|v|v.is_ascii_hexdigit()&&!v.is_ascii_uppercase()),"invalid destination scope fingerprint");
  Ok(Self{owner_id:owner_id.into(),root_native:root_native.into(),state_native:state_native.into(),root_full_native:root_native.into(),state_full_native:state_native.into(),destination_scope:destination_scope.into(),creation_checksum_seed:None})
 }
 fn from_registered_owner(owner_id:&str,root_legacy:&str,state_legacy:&str,workspace:&cloudsync_base::model::Workspace,spec:&ProcessorRouteSpec)->Result<Self>{
  workspace.verify()?;
  let mut binding=Self::from_verified_owner(owner_id,root_legacy,state_legacy,&spec.scope)?;binding.creation_checksum_seed=spec.creation_checksum_seed;
  binding.root_full_native=full_root_identity(&workspace.root)?;
  binding.state_full_native=full_directory_identity(&workspace.state)?;
  workspace.verify()?;binding.verify_registered_physical(workspace)?;Ok(binding)
 }
 fn verify_registered_physical(&self,workspace:&cloudsync_base::model::Workspace)->Result<()>{
  workspace.verify()?;
  ensure!(full_root_identity(&workspace.root)?==self.root_full_native&&full_directory_identity(&workspace.state)?==self.state_full_native,"full physical processor-family workspace identity changed");
  workspace.verify()
 }
 fn digest(&self)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(self)?).to_hex().to_string())}
}

/// Only the root may be the sync root of Files On-Demand, never the index.
fn full_root_identity(path:&std::path::Path)->Result<String>{
 #[cfg(windows)]{cloudsync_base::model::workspace_root_full_identity(path)}
 #[cfg(not(windows))]{full_directory_identity(path)}
}
#[doc(hidden)] pub fn full_directory_identity(path:&std::path::Path)->Result<String>{
 #[cfg(windows)]{return cloudsync_base::model::ordinary_directory_full_identity(path)}
 #[cfg(unix)]{
  use std::os::unix::fs::{OpenOptionsExt,MetadataExt};
  let held=std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_DIRECTORY|libc::O_CLOEXEC).open(path)?;
  let m=held.metadata()?;let current=std::fs::symlink_metadata(path)?;
  ensure!(m.is_dir()&&current.is_dir()&&!current.file_type().is_symlink()&&m.ino()!=0&&m.dev()==current.dev()&&m.ino()==current.ino(),"full POSIX directory identity unavailable");
  return Ok(format!("unix:{:016x}:{:016x}",m.dev(),m.ino()))
 }
 #[cfg(not(any(windows,unix)))]{let _=path;anyhow::bail!("full native directory identity is not qualified")}
}

/// Correlation only. The pipe name is not a credential or writer grant.
#[derive(Clone,Copy,PartialEq,Eq)]
#[doc(hidden)] pub struct OwnerControlEndpoint([u8;32]);
/// Role is only endpoint correlation. The actual registered owner remains
/// the sole permission to host and execute controls.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum OwnerControlRole{ManagedMarker2,ManagedV4,OrdinaryPolicy}
impl OwnerControlEndpoint{
 #[doc(hidden)] pub fn bytes(self)->[u8;32]{self.0}
 #[doc(hidden)] pub fn with_role(self,role:OwnerControlRole)->Self{
  let mut h=blake3::Hasher::new_derive_key("CloudSync owner control role endpoint v1");
  h.update(&self.0);h.update(&[match role{OwnerControlRole::ManagedMarker2=>1,OwnerControlRole::ManagedV4=>2,OwnerControlRole::OrdinaryPolicy=>3}]);Self(*h.finalize().as_bytes())
 }
}
fn owner_control_endpoint(binding:&FamilyOwnerBinding,family:ProcessorFamily,mode:&str,cloud:bool)->Result<OwnerControlEndpoint>{
 let digest=blake3::hash(&serde_json::to_vec(&("CloudSync/owner-control/v1",binding,family_text(family),mode,cloud))?);
 Ok(OwnerControlEndpoint(*digest.as_bytes()))
}
/// Only an existing *exclusive* registered Workspace can produce a listener
/// host. Shared control observers cannot synthesize this type or transfer the
/// writer lock. The listener retains the actual owner for its own lifetime.
#[doc(hidden)] pub struct OwnerControlHost{ endpoint:OwnerControlEndpoint, _workspace:cloudsync_base::model::Workspace }
impl OwnerControlHost{#[doc(hidden)] pub fn endpoint(&self)->OwnerControlEndpoint{self.endpoint}}
/// Existing registered read-only observation. It deliberately contains no
/// VerifiedProcessorFamily and no way to obtain a writer owner.
pub struct OwnerControlObservation{
 endpoint:OwnerControlEndpoint,workspace:cloudsync_base::model::Workspace,registry:crate::workspaces::Registry,
 profile:String,root:std::path::PathBuf,state:std::path::PathBuf,mode:String,cloud:bool,family:ProcessorFamily,
 scope:String,binding:FamilyOwnerBinding,
}
impl OwnerControlObservation{
 pub(crate) fn endpoint(&self)->OwnerControlEndpoint{self.endpoint}
 pub(crate) fn verify_current(&self)->Result<()>{
  let spec=ProcessorRouteSpec{family:self.family,scope:self.scope.clone(),creation_checksum_seed:self.binding.creation_checksum_seed};
  let owner=self.registry.inspect_registered_family(&self.profile,&self.root,&self.state,self.family)?;
  owner.verify_runtime_mode(&self.mode,self.cloud)?;
  let actual=inspect_registered_spec(&owner,&spec)?;
  ensure!(actual.binding==self.binding&&actual.family==self.family&&owner_control_endpoint(&actual.binding,self.family,&self.mode,self.cloud)?==self.endpoint,
    "owner control observation binding changed");
  self.binding.verify_registered_physical(&self.workspace)?;owner.verify_current()?;Ok(())
 }
}
fn family_text(f:ProcessorFamily)->&'static str{match f{ProcessorFamily::CloudSync=>"cloudsync",ProcessorFamily::Restic=>"restic"}}
fn parse_family(s:&str)->Result<ProcessorFamily>{match s{"cloudsync"=>Ok(ProcessorFamily::CloudSync),"restic"=>Ok(ProcessorFamily::Restic),_=>anyhow::bail!("unknown durable processor family")}}
fn agree(config:ProcessorFamily,registration:Option<ProcessorFamily>)->Result<()>{
 ensure!(registration.is_none_or(|v|v==config),"config and verified registration processor families differ");Ok(())
}

/// Construct this only from the registration/standalone fresh-owner receipt.
/// Actual adapter is supplied by the owner-registration implementation, not
/// arbitrary runtime callers. Test constructor is private to this module.
struct FreshProcessorEnrollment{
 binding:FamilyOwnerBinding,
 family:ProcessorFamily,
}
impl FreshProcessorEnrollment{
 fn from_fresh_owner(binding:FamilyOwnerBinding,config:ProcessorFamily,registered:Option<ProcessorFamily>)->Result<Self>{agree(config,registered)?;Ok(Self{binding,family:config})}
}

/// Opaque, issued only after actual shared state authority row and checked
/// owner/config/registry agreement. Not a storage credential or permission.
pub struct VerifiedProcessorFamily{binding:FamilyOwnerBinding,family:ProcessorFamily,created:bool,registry:Option<crate::workspaces::Registry>}
impl cloudsync_base::processor_family::sealed::VerifiedWorkspaceFamilySealed for VerifiedProcessorFamily{}
impl cloudsync_base::processor_family::VerifiedWorkspaceFamily for VerifiedProcessorFamily{
    #[inline]
    fn require_cloudsync(&self)->Result<()>{self.cloudsync().map(|_|())}
    #[inline]
    fn verify_workspace(&self,workspace:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<()>{Self::verify_workspace(self,workspace,config)}
    #[inline]
    fn verify_workspace_readonly(&self,workspace:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<()>{Self::verify_workspace_readonly(self,workspace,config)}
    #[inline]
    fn was_fresh_enrollment(&self)->bool{self.created}
}
impl std::fmt::Debug for VerifiedProcessorFamily{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("VerifiedProcessorFamily").field("family",&self.family).field("created",&self.created).finish_non_exhaustive()}}
pub struct CloudSyncFamilyRoute<'a>(&'a VerifiedProcessorFamily);
pub struct ResticFamilyRoute<'a>(&'a VerifiedProcessorFamily);
impl VerifiedProcessorFamily{
 pub fn cloudsync(&self)->Result<CloudSyncFamilyRoute<'_>>{ensure!(self.family==ProcessorFamily::CloudSync,"CloudSync processor route forbidden by immutable family");Ok(CloudSyncFamilyRoute(self))}
 pub fn restic(&self)->Result<ResticFamilyRoute<'_>>{ensure!(self.family==ProcessorFamily::Restic,"Restic repository route forbidden by immutable family");Ok(ResticFamilyRoute(self))}
 #[doc(hidden)] pub fn owner_control_host(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config,mode:&str,cloud:bool)->Result<OwnerControlHost>{
  w.require_exclusive_owner()?;self.verify_workspace(w,config)?;
  let registry=self.registry.as_ref().context("actual registry owner binding absent")?;
  let owner=registry.registered_family_owner(&self.binding.owner_id,w,self.family)?;
  owner.verify_runtime_mode(mode,cloud)?;owner.verify_current()?;
  self.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
  Ok(OwnerControlHost{endpoint:owner_control_endpoint(&self.binding,self.family,mode,cloud)?,_workspace:w.clone()})
 }
 pub fn family(&self)->ProcessorFamily{self.family}
 pub fn was_fresh_enrollment(&self)->bool{self.created}
 /// Revalidate hot config/reload against the same immutable processor and
 /// destination binding; no new storage credential or owner permission.
 /// Canonical remote-management correlation keys from an already verified
 /// owner and actual storage root/owner observation. These are NOT a
 /// capability, enrollment permit, or substitute for persisted root proofs.
 /// Stable nonsecret components only; no credentials, pathname fallback
 /// or provider-name switching. Caller supplies actual driver attestation.
 pub(crate) fn remote_management_binding_keys(&self,destination:&str,actual_remote_root:&str,
 authenticated_storage_owner:&str)->Result<([u8;32],[u8;32])>{
  self.cloudsync()?;
  ensure!(self.registry.is_some()&&destination==self.binding.destination_scope&&
    !actual_remote_root.is_empty()&&actual_remote_root.len()<=2048&&!actual_remote_root.chars().any(char::is_control)&&
    authenticated_storage_owner.len()==64&&authenticated_storage_owner.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),
    "actual remote-management storage/owner binding unavailable");
  fn append(h:&mut blake3::Hasher,v:&[u8]){h.update(&(v.len() as u64).to_le_bytes());h.update(v);}
  let mut scope=blake3::Hasher::new();scope.update(b"CS/remote-management-scope/v1");
  append(&mut scope,destination.as_bytes());append(&mut scope,actual_remote_root.as_bytes());
  let scope=*scope.finalize().as_bytes();
  let mut owner=blake3::Hasher::new();owner.update(b"CS/remote-management-owner/v1");
  append(&mut owner,&scope);append(&mut owner,self.binding.owner_id.as_bytes());
  append(&mut owner,self.binding.root_full_native.as_bytes());append(&mut owner,self.binding.state_full_native.as_bytes());
  append(&mut owner,authenticated_storage_owner.as_bytes());
  Ok((scope,*owner.finalize().as_bytes()))
 }
 pub fn require_config(&self,config:&cloudsync_store::remote_store::Config)->Result<()>{
  self.require_spec(&ProcessorRouteSpec::config(config)?)
 }
 fn require_spec(&self,spec:&ProcessorRouteSpec)->Result<()>{spec.require_family(self.family)?;ensure!(spec.scope==self.binding.destination_scope&&spec.creation_checksum_seed==self.binding.creation_checksum_seed,"processor transport or immutable creation seed changed");Ok(())}
 fn verify_workspace_spec(&self,w:&cloudsync_base::model::Workspace,spec:&ProcessorRouteSpec)->Result<()>{
   self.require_spec(spec)?;let registry=self.registry.as_ref().context("actual registry owner binding absent")?;
   let owner=registry.registered_family_owner(&self.binding.owner_id,w,self.family)?;
   let actual=load_registered_spec(&owner,spec)?;self.require_same_owner(&actual.binding)?;Ok(())
 }
 pub fn verify_workspace(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<()>{self.verify_workspace_spec(w,&ProcessorRouteSpec::config(config)?)}
 /// Pure queued owner observation. Do not enter the writer/recovery opener
 /// to implement a read-only management policy or inventory request.
 #[doc(hidden)]
 pub fn verify_workspace_readonly(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<()>{
  let spec=ProcessorRouteSpec::config(config)?;self.require_spec(&spec)?;
  let registry=self.registry.as_ref().context("actual registry owner binding absent")?;
  let owner=registry.registered_family_owner(&self.binding.owner_id,w,self.family)?;
  owner.verify_current()?;spec.require_family(owner.family())?;
  let binding=FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.workspace(),&spec)?;
  let actual=inspect_existing_bound_owner(owner.workspace(),&binding,spec.family,owner.family())?;
  owner.verify_current()?;actual.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
  actual.verify_registration_physical(owner.workspace())?;self.require_same_owner(&actual.binding)
 }

 pub fn verify_native_client_workspace(&self,w:&cloudsync_base::model::Workspace,endpoint:&str)->Result<()>{self.verify_workspace_spec(w,&ProcessorRouteSpec::native_client(endpoint)?)}
 pub fn verify_native_server_workspace(&self,w:&cloudsync_base::model::Workspace)->Result<()>{self.verify_workspace_spec(w,&ProcessorRouteSpec::native_server()?)}
 /// Narrow fresh-direct qualification: the family enrollment is the sole
 /// state component, with its exact authority/witness and no sidecars. Other
 /// pre-existing or ambiguous workspace index data remains HOLD.
 #[doc(hidden)] pub fn verify_fresh_authority_only(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<cloudsync_workspace_state::AuthoritySeal>{
  ensure!(self.created,"runtime family observation is not a fresh enrollment receipt");self.verify_unused_authority_only(w,config)
 }
 /// The same proof for a workspace whose first start was interrupted: its
 /// registration exists, and the shared state holds nothing else yet.
 #[doc(hidden)] pub fn verify_unused_authority_only(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<cloudsync_workspace_state::AuthoritySeal>{
  self.require_config(config)?;
  let registry=self.registry.as_ref().context("actual registry owner binding absent")?;
  let owner=registry.registered_family_owner(&self.binding.owner_id,w,self.family)?;
  owner.verify_current()?;
  self.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;self.verify_registration_physical(w)?;
  let proof=crate::workspace_policy_state::owned_state_scope_supplier(&w.state)?;
  let scope=proof.as_ref().map(|p|cloudsync_workspace_state::LocalExcludedScope::new(&w.state,p.as_ref())).transpose()?;
  let (seal,verified)=cloudsync_workspace_state::inspect_qualified_authority_scoped(&w.state,scope.as_ref(),|tx,seal|{
    ensure!(seal.schema_modules.get(MODULE)==Some(&VERSION),"family authority schema differs");
    let expected_ws=crate::workspaces::CURRENT_WORKSPACE_SCHEMA_VERSION as i64;
    ensure!(seal.schema_modules.get(WORKSPACE_SCHEMA_MODULE)==Some(&expected_ws),"workspace schema version differs");
    match config.cloudsync_checksum_compatibility_seed {
     None=>{
      ensure!(seal.schema_modules.len()==2,"other state components prevent fresh-only qualification");
      // A module registry is not by itself proof of a pristine schema. An
      // interrupted or foreign writer may have left an unregistered table,
      // view, trigger or index. No such object belongs to a sole family seal.
      let mut q=tx.prepare("SELECT type,name,tbl_name FROM main.sqlite_schema ORDER BY name")?;
      let objects=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
      let known=["processor_family_binding","schema_versions"].map(|name|("table".to_owned(),name.to_owned(),name.to_owned()));
      ensure!(objects==known,"unexpected state schema objects prevent fresh-only qualification");
      let rows:i64=tx.query_row("SELECT count(*) FROM processor_family_binding",[],|r|r.get(0))?;
      ensure!(rows==1,"unexpected processor-family rows prevent fresh-only qualification");
     },
     Some(seed)=>{
      #[cfg(windows)] {ensure!(seal.schema_modules.len()==3&&seal.schema_modules.get("processor_policy")==Some(&2),"nonpristine seeded family schema");crate::workspace_policy_binding::verify_pristine_fresh_checksum_policy(tx,w,config,seed)?;}
      #[cfg(not(windows))] {let _=seed;anyhow::bail!("checksum creation seed fresh proof unavailable")}
     }
    }
    load_bound_owner(tx,&self.binding,config.processor_family,Some(owner.family()))
  })?;
  self.require_same_owner(&verified.binding)?;self.verify_registration_physical(w)?;owner.verify_current()?;Ok(seal)
 }
 pub(crate) fn verify_registry(&self,registry:&crate::workspaces::Registry)->Result<()>{ensure!(self.registry.as_ref().is_some_and(|r|r.same_authority(registry)),"processor family registry authority differs");Ok(())}
 pub(crate) fn require_same_owner(&self,current:&FamilyOwnerBinding)->Result<()>{ensure!(&self.binding==current,"processor route owner generation changed");Ok(())}
 pub(crate) fn verify_registration_physical(&self,workspace:&cloudsync_base::model::Workspace)->Result<()>{self.binding.verify_registered_physical(workspace)}
 #[doc(hidden)] pub fn verify_registration_owner(&self,profile:&str,root_id:&str,state_id:&str,family:ProcessorFamily)->Result<()>{
  ensure!(self.binding.owner_id==profile&&self.binding.root_native==root_id&&self.binding.state_native==state_id&&self.family==family,
   "processor family receipt does not belong to pending registration");Ok(())
 }
}
impl CloudSyncFamilyRoute<'_>{
 pub(crate) fn verify_owner(&self,current:&FamilyOwnerBinding)->Result<()>{self.0.require_same_owner(current)}
}
impl ResticFamilyRoute<'_>{
 pub(crate) fn verify_owner(&self,current:&FamilyOwnerBinding)->Result<()>{self.0.require_same_owner(current)}
 pub fn require_native_password(&self,password:&str)->Result<()>{ensure!(!password.is_empty(),"Restic native repository password required");Ok(())}
}

/// Must receive the verified current owner's shared state Connection.
/// Module/schema creation AND singleton family row commit in one transaction.
/// Idempotent only for exact same already enrolled family and owner. The only
/// SQL update is `replace_restic_scope`; any different owner or family is a refusal.
fn enroll_created_owner(conn:&mut Connection,fresh:&FreshProcessorEnrollment)->Result<VerifiedProcessorFamily>{
 enroll_created_owner_and_policy(conn,fresh,|_|Ok(()))
}
const WORKSPACE_SCHEMA_MODULE:&str="workspace_schema";
fn ensure_workspace_schema_version(conn:&mut Connection)->Result<()>{
 let expected=crate::workspaces::CURRENT_WORKSPACE_SCHEMA_VERSION as i64;
 let existing:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[WORKSPACE_SCHEMA_MODULE],|r|r.get(0)).optional()?;
 match existing{
  Some(v) if v==expected=>Ok(()),
  Some(v) if v==crate::workspaces::WORKSPACE_SCHEMA_V2_UNVERSIONED_FAMILY as i64=>{
   conn.execute("UPDATE schema_versions SET version=?1 WHERE module=?2 AND version=?3",params![expected,WORKSPACE_SCHEMA_MODULE,v])?;
   Ok(())
  }
  Some(v)=>anyhow::bail!("unsupported workspace_schema version {v} (expected {expected}); rebuild workspace required"),
  None=>{
   cloudsync_workspace_state::ensure_schema(conn,WORKSPACE_SCHEMA_MODULE,expected,|_|Ok(()))?;
   Ok(())
  }
 }
}
fn enroll_created_owner_and_policy(conn:&mut Connection,fresh:&FreshProcessorEnrollment,init:impl FnOnce(&rusqlite::Transaction<'_>)->Result<()>)->Result<VerifiedProcessorFamily>{
 let raw=serde_json::to_vec(&fresh.binding)?;let digest=fresh.binding.digest()?;let family=family_text(fresh.family);
 cloudsync_workspace_state::ensure_schema(conn,MODULE,VERSION,|tx|{
  tx.execute_batch("CREATE TABLE processor_family_binding(id INTEGER PRIMARY KEY CHECK(id=1),owner BLOB NOT NULL,owner_b3 TEXT NOT NULL,family TEXT NOT NULL CHECK(family IN ('cloudsync','restic')));")?;
  tx.execute("INSERT INTO processor_family_binding VALUES(1,?1,?2,?3)",params![raw,digest,family])?;init(tx)?;Ok(())
 })?;
 ensure_workspace_schema_version(conn)?;
 let mut verified=load_bound_owner(conn,&fresh.binding,fresh.family,None)?;verified.created=true;Ok(verified)
}

/// No ensure_schema/open(create) in the read path: missing field or row is
/// explicitly held. Caller obtains Connection via open_existing/scoped only
/// after verifying current physical state authority.
fn load_bound_owner(conn:&Connection,binding:&FamilyOwnerBinding,config:ProcessorFamily,registration:Option<ProcessorFamily>)->Result<VerifiedProcessorFamily>{
 if conn.is_autocommit(){let tx=conn.unchecked_transaction()?;let verified=load_bound_owner(&tx,binding,config,registration)?;tx.commit()?;return Ok(verified)}
 agree(config,registration)?;
 let (owner,digest,family)=read_bound_owner(conn)?;
 ensure!(owner==*binding&&digest==binding.digest()?,"processor-family belongs to different physical owner/config scope");
 ensure!(family==config,"immutable processor family changed; no alternate processor pipeline");
 crate::external_config_edit::require_settled(conn)?;
 Ok(VerifiedProcessorFamily{binding:owner,family,created:false,registry:None})
}
/// The intact stored row, not yet compared with any workspace.
fn read_bound_owner(conn:&Connection)->Result<(FamilyOwnerBinding,String,ProcessorFamily)>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
 ensure!(version==Some(VERSION),"immutable processor-family enrollment unavailable or prior short-ID schema; retained, explicit full-native qualification required");
 let (n,stored,digest,family):(i64,Option<Vec<u8>>,String,String)=conn.query_row(
  "SELECT length(owner),CASE WHEN length(owner)<=4096 THEN owner END,owner_b3,family FROM processor_family_binding WHERE id=1",[],
  |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).context("immutable processor-family row missing")?;
 let stored=stored.context("processor owner row exceeds bound")?;ensure!(n==stored.len()as i64,"processor owner row size changed");
 ensure!(blake3::hash(&stored).to_hex().as_str()==digest,"processor owner binding corrupt");
 Ok((serde_json::from_slice(&stored)?,digest,parse_family(&family)?))
}
/// Adds the repository format to a Restic row that holds the bare destination.
/// Owner, folders, destination and family must match exactly. All or nothing.
fn replace_restic_scope(conn:&mut Connection,old:&FamilyOwnerBinding,new:&FamilyOwnerBinding)->Result<()>{
 let restic=ProcessorFamily::Restic;
 let tx=conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
 load_bound_owner(&tx,old,restic,Some(restic))?;
 let changed=tx.execute("UPDATE processor_family_binding SET owner=?1,owner_b3=?2 WHERE id=1 AND owner_b3=?3 AND family='restic'",
  params![serde_json::to_vec(new)?,new.digest()?,old.digest()?])?;
 ensure!(changed==1,"Restic registration changed meanwhile; retained");
 load_bound_owner(&tx,new,restic,Some(restic))?;
 tx.commit()?;Ok(())
}
/// True only for a row that is exactly this workspace with this destination,
/// written before the repository format was part of the scope. Reads only;
/// every other difference is left to the ordinary checks.
#[doc(hidden)] pub fn restic_scope_lacks_format(registry:&crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,
 config:&cloudsync_store::remote_store::Config)->Result<bool>{
 let owner=registry.inspect_registered_family(profile,root,state,ProcessorFamily::Restic)?;
 let old=FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.workspace(),&ProcessorRouteSpec::restic_without_format(config)?)?;
 let (stored,_,family)=inspect_owner_state(owner.workspace(),read_bound_owner)?;
 owner.verify_current()?;
 Ok(stored==old&&family==ProcessorFamily::Restic)
}
/// Moves such a row to the current scope, under the exclusive workspace lock.
/// Only a repository that has proven the standard format can lead here: `prove`
/// authenticates it under this lock, before anything is written.
#[doc(hidden)] pub fn add_proven_format_to_restic_scope(registry:&crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,
 config:&cloudsync_store::remote_store::Config,prove:impl FnOnce(&cloudsync_base::model::Workspace)->Result<()>)->Result<()>{
 let workspace=cloudsync_base::model::Workspace::open(root,state)?;
 let (old,new)=restic_scopes(registry,profile,&workspace,config)?;
 // Existing exact old scope, read-only, then authenticate while holding the
 // owner. No state authority write until prior immutable repository ID agrees.
 inspect_existing_bound_owner(&workspace,&old,ProcessorFamily::Restic,ProcessorFamily::Restic)?;
 prove(&workspace)?;
 registry.registered_family_owner(profile,&workspace,ProcessorFamily::Restic)?.verify_current()?;
 replace_restic_scope(&mut open_authority(&workspace,false)?,&old,&new)?;
 registry.registered_family_owner(profile,&workspace,ProcessorFamily::Restic)?.verify_current()?;Ok(())
}
fn restic_scopes(registry:&crate::workspaces::Registry,profile:&str,workspace:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<(FamilyOwnerBinding,FamilyOwnerBinding)>{
 let owner=registry.registered_family_owner(profile,workspace,ProcessorFamily::Restic)?;
 let bind=|spec:ProcessorRouteSpec|FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),workspace,&spec);
 Ok((bind(ProcessorRouteSpec::restic_without_format(config)?)?,bind(ProcessorRouteSpec::config(config)?)?))
}
/// Puts a registration back into the state from before the format was recorded.
#[cfg(any(test,feature="test-fixtures"))]
#[doc(hidden)] pub fn forget_restic_format(registry:&crate::workspaces::Registry,profile:&str,workspace:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<()>{
 let (old,new)=restic_scopes(registry,profile,workspace,config)?;
 replace_restic_scope(&mut open_authority(workspace,false)?,&new,&old)
}

/// Read-only startup qualification authorizes only acquiring the actual owner
/// lease. It cannot select a processor route or authorize provider mutation.
/// A live owner must be rechecked after exclusivity is acquired.
#[derive(Debug)]
pub(crate) struct ProcessorFamilyPreflight{binding:FamilyOwnerBinding,family:ProcessorFamily}
impl ProcessorFamilyPreflight{
 pub(crate) fn require_cloudsync_config(&self,config:&cloudsync_store::remote_store::Config)->Result<()>{
  config.require_processor_family(ProcessorFamily::CloudSync)?;
  ensure!(self.family==ProcessorFamily::CloudSync&&config.destination_fingerprint()?==self.binding.destination_scope&&config.cloudsync_checksum_compatibility_seed==self.binding.creation_checksum_seed,"auxiliary CloudSync family binding changed");Ok(())
 }
 pub(crate) fn verify_locked(&self,verified:&VerifiedProcessorFamily)->Result<()>{
  ensure!(self.family==verified.family&&self.binding==verified.binding,"processor authority changed after startup inspection");Ok(())
 }
}
pub(crate) fn inspect_registered(owner:&crate::workspaces::RegisteredFamilyInspection<'_>,config:&cloudsync_store::remote_store::Config)->Result<ProcessorFamilyPreflight>{inspect_registered_spec(owner,&ProcessorRouteSpec::config(config)?)}
fn inspect_registered_spec(owner:&crate::workspaces::RegisteredFamilyInspection<'_>,spec:&ProcessorRouteSpec)->Result<ProcessorFamilyPreflight>{
 owner.verify_current()?;
 spec.require_family(owner.family())?;
 let binding=FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.workspace(),spec)?;
 let verified=inspect_existing_bound_owner(owner.workspace(),&binding,spec.family,owner.family())?;
 owner.verify_current()?;
 verified.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
 verified.verify_registration_physical(owner.workspace())?;
 Ok(ProcessorFamilyPreflight{binding:verified.binding,family:verified.family})
}
/// Pure existing authority re-observation. The actual registry owner is
/// checked by its caller before and after this readonly SQLite snapshot.
fn inspect_existing_bound_owner(workspace:&cloudsync_base::model::Workspace,binding:&FamilyOwnerBinding,
 family:ProcessorFamily,registered:ProcessorFamily)->Result<VerifiedProcessorFamily>{
 inspect_owner_state(workspace,|conn|load_bound_owner(conn,binding,family,Some(registered)))
}
fn inspect_owner_state<T>(workspace:&cloudsync_base::model::Workspace,mut read:impl FnMut(&Connection)->Result<T>)->Result<T>{
 let proof=crate::workspace_policy_state::owned_state_scope_supplier(&workspace.state)?;
 let scope=proof.as_ref().map(|p|cloudsync_workspace_state::LocalExcludedScope::new(&workspace.state,p.as_ref())).transpose()?;
 for attempt in 0..6{
  match cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&workspace.state,scope.as_ref(),|tx,_|read(tx)){
   Ok((_,value))=>return Ok(value),
   Err(err) if attempt<5 && (
    err.downcast_ref::<std::io::Error>().is_some_and(|e|e.kind()==std::io::ErrorKind::NotFound||e.raw_os_error()==Some(32))
    || err.downcast_ref::<rusqlite::Error>().is_some_and(|e|matches!(e.sqlite_error_code(),Some(rusqlite::ErrorCode::DatabaseBusy|rusqlite::ErrorCode::DatabaseLocked)))
    || matches!(err.to_string().as_str(),
     "state main not checkpointed or actively open; HOLD"
     |"incomplete active WAL pair; HOLD"
     |"state authority changed during read"
     |"live state artifact replaced")
   )=>{
    std::thread::sleep(std::time::Duration::from_millis(25));
   }
   Err(err)=>return Err(err),
  }
 }
 unreachable!()
}
fn open_authority(workspace:&cloudsync_base::model::Workspace,create:bool)->Result<Connection>{
 workspace.verify()?;
 let proof=crate::workspace_policy_state::owned_state_scope_supplier(&workspace.state)?;
 let scope=proof.as_ref().map(|p|cloudsync_workspace_state::LocalExcludedScope::new(&workspace.state,p.as_ref())).transpose()?;
 let conn=match (create,scope.as_ref()){
  (true,Some(scope))=>cloudsync_workspace_state::open_scoped(&workspace.state,scope)?,
  (true,None)=>cloudsync_workspace_state::open(&workspace.state)?,
  (false,Some(scope))=>cloudsync_workspace_state::open_existing_scoped(&workspace.state,scope)?,
  (false,None)=>cloudsync_workspace_state::open_existing(&workspace.state)?,
 };
 workspace.verify()?;Ok(conn)
}
/// Creation-only actual typed handoff. FreshRegisteredOwner is issued only
/// by the pending registration creation transaction with its actual owner
/// lease. A caller cannot substitute an unrelated state connection.
pub(crate) fn enroll_registered(owner:&crate::workspaces::FreshRegisteredOwner<'_>,config:&cloudsync_store::remote_store::Config)->Result<VerifiedProcessorFamily>{enroll_registered_spec_with_config(owner,&ProcessorRouteSpec::config(config)?,Some(config))}
fn enroll_registered_spec_with_config(owner:&crate::workspaces::FreshRegisteredOwner<'_>,spec:&ProcessorRouteSpec,config:Option<&cloudsync_store::remote_store::Config>)->Result<VerifiedProcessorFamily>{
 owner.verify_current()?;
 spec.require_family(owner.family())?;
 let binding=FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.workspace(),spec)?;
 let fresh=FreshProcessorEnrollment::from_fresh_owner(binding,spec.family,Some(owner.family()))?;
 let mut conn=open_authority(owner.workspace(),true)?;
 let mut verified=match config.and_then(|c|c.cloudsync_checksum_compatibility_seed.map(|seed|(c,seed))){
  None=>enroll_created_owner(&mut conn,&fresh)?,
  Some((config,seed))=>{
   #[cfg(windows)] {
    ensure!(owner.family()==ProcessorFamily::CloudSync,"checksum creation seed belongs only to CloudSync");
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module=?1)",[MODULE],|r|r.get::<_,bool>(0))?,"existing family evidence cannot admit a fresh checksum seed");
    enroll_created_owner_and_policy(&mut conn,&fresh,|tx|crate::workspace_policy_binding::seed_fresh_checksum_policy(tx,owner.workspace(),config,seed))?
   }
   #[cfg(not(windows))] {let _=(config,seed);anyhow::bail!("explicit checksum creation seed requires qualified workspace policy enrollment")}
  }
 };verified.registry=Some(owner.registry().clone());
 owner.verify_current()?;
 verified.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
 verified.verify_registration_physical(owner.workspace())?;
 Ok(verified)
}
/// Runtime owner gate: only an actual validated current registration, opened
/// state authority, and matching immutable row may select a processor family.
pub(crate) fn load_registered(owner:&crate::workspaces::RegisteredFamilyOwner<'_>,config:&cloudsync_store::remote_store::Config)->Result<VerifiedProcessorFamily>{load_registered_spec(owner,&ProcessorRouteSpec::config(config)?)}
fn load_registered_spec(owner:&crate::workspaces::RegisteredFamilyOwner<'_>,spec:&ProcessorRouteSpec)->Result<VerifiedProcessorFamily>{
 owner.verify_current()?;
 spec.require_family(owner.family())?;
 let binding=FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.workspace(),spec)?;
 let conn=open_authority(owner.workspace(),false)?;
 let mut verified=load_bound_owner(&conn,&binding,spec.family,Some(owner.family()))?;verified.registry=Some(owner.registry().clone());
 owner.verify_current()?;
 verified.verify_registration_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.family())?;
 verified.verify_registration_physical(owner.workspace())?;
 Ok(verified)
}
/// Explicit repair helper for a pre-`processor_family` CloudSync workspace
/// whose registration is already valid and active, but whose `state.db` does
/// not yet have a `processor_family` module/row. Never overwrites an existing
/// binding (returns `Ok(false)` if valid, error if conflicting/corrupt) and
/// refuses Restic (governed separately by repository-ID upgrade qualification).
pub fn repair_legacy_cloudsync_binding(
 registry:&crate::workspaces::Registry,
 profile:&str,
 config:Option<&cloudsync_store::remote_store::Config>,
 endpoint:Option<&str>,
)->Result<bool>{
 let record=registry.read_registry_snapshot()?.take(profile)?.context("workspace registration unavailable")?;
 ensure!(!record.retired,"workspace is retired; processor family binding unchanged");
 ensure!(record.processor_family==ProcessorFamily::CloudSync,"legacy automatic binding repair applies only to CloudSync workspaces");
 let spec=match record.mode.as_str(){
  "native"=>ProcessorRouteSpec::native_client(endpoint.context("native workspace endpoint required for legacy binding repair")?)?,
  "native-server"=>ProcessorRouteSpec::native_server()?,
  "wps"|"direct"|"onedrive"|"google-drive"|"managed-local"=>{
   let cfg=config.context("storage config required for legacy binding repair")?;
   cfg.require_processor_family(ProcessorFamily::CloudSync)?;
   ProcessorRouteSpec::config(cfg)?
  }
  other=>anyhow::bail!("unsupported mode for legacy binding repair: {other}"),
 };
 let workspace=cloudsync_base::model::Workspace::open(&record.root,&record.state)?;
 let owner=registry.registered_family_owner(profile,&workspace,ProcessorFamily::CloudSync)?;
 let mut conn=open_authority(&workspace,true)?;
 let has_module:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module=?1)",[MODULE],|r|r.get(0))?;
 let has_table:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='processor_family_binding')",[],|r|r.get(0))?;
 if has_module||has_table{
  ensure_workspace_schema_version(&mut conn)?;
  let _=load_registered_spec(&owner,&spec)?;
  return Ok(false);
 }
 let binding=FamilyOwnerBinding::from_registered_owner(owner.profile(),owner.root_id(),owner.state_id(),owner.workspace(),&spec)?;
 let fresh=FreshProcessorEnrollment::from_fresh_owner(binding,ProcessorFamily::CloudSync,Some(owner.family()))?;
 let _=enroll_created_owner(&mut conn,&fresh)?;
 ensure_workspace_schema_version(&mut conn)?;
 let _=load_registered_spec(&owner,&spec)?;
 Ok(true)
}
/// Combined runtime handoff after the startup preflight, preserving the
/// caller's actual exclusive Workspace rather than dropping/reopening it.
pub(crate) fn require_existing_registered_workspace(registry:&crate::workspaces::Registry,profile:&str,workspace:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config,preflight:&ProcessorFamilyPreflight)->Result<VerifiedProcessorFamily>{
 let owner=registry.registered_family_owner(profile,workspace,config.processor_family)?;
 let current=load_registered(&owner,config)?;
 preflight.verify_locked(&current)?;
 Ok(current)
}
/// Explicit existing-owner cloud-mode transition. Family and target binding
/// remain immutable. Prepare does not write registration; the old record and
/// actual owner are requalified by the shared Registry at final commit.
pub struct RuntimeModeTransition{binding:FamilyOwnerBinding,registry:crate::workspaces::Registry,old_mode:String,old_cloud:bool,target_cloud:bool}
impl RuntimeModeTransition{
 pub fn commit(self,w:&cloudsync_base::model::Workspace,verified:&VerifiedProcessorFamily,config:&cloudsync_store::remote_store::Config)->Result<()>{self.commit_spec(w,verified,&ProcessorRouteSpec::config(config)?)}
 pub fn commit_native_client(self,w:&cloudsync_base::model::Workspace,verified:&VerifiedProcessorFamily,endpoint:&str)->Result<()>{self.commit_spec(w,verified,&ProcessorRouteSpec::native_client(endpoint)?)}
 fn commit_spec(self,w:&cloudsync_base::model::Workspace,verified:&VerifiedProcessorFamily,spec:&ProcessorRouteSpec)->Result<()>{
  verified.require_same_owner(&self.binding)?;verified.verify_registry(&self.registry)?;verified.verify_workspace_spec(w,spec)?;
  let registry=verified.registry.as_ref().context("runtime transition registry absent")?;
  let owner=registry.registered_family_owner(&verified.binding.owner_id,w,verified.family)?;
  owner.verify_runtime_mode(&self.old_mode,self.old_cloud)?;
  registry.begin_runtime_mode_transition(&owner,verified,self.target_cloud)?.commit()
 }
}
impl VerifiedProcessorFamily{
 /// Active worker has already been explicitly asked to detach and owns its
 /// existing Workspace. No new owner is acquired here and no registry state
 /// changes before the actual CF detach/unregister succeeds.
 pub fn begin_native_client_detach(&self,w:&cloudsync_base::model::Workspace,endpoint:&str)->Result<Option<RuntimeModeTransition>>{
  self.begin_detach_spec(w,&ProcessorRouteSpec::native_client(endpoint)?,Some("native"))
 }
 pub fn begin_configured_detach(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<Option<RuntimeModeTransition>>{
  self.begin_detach_spec(w,&ProcessorRouteSpec::config(config)?,None)
 }
 fn begin_detach_spec(&self,w:&cloudsync_base::model::Workspace,spec:&ProcessorRouteSpec,required_mode:Option<&str>)->Result<Option<RuntimeModeTransition>>{
  self.verify_workspace_spec(w,spec)?;let registry=self.registry.as_ref().context("detach registry authority absent")?;
  let inspection=registry.inspect_registered_family(&self.binding.owner_id,&w.root,&w.state,self.family)?;
  let mode=inspection.runtime_mode().to_owned();let cloud=inspection.cloud_enabled();
  ensure!(required_mode.map_or(matches!(mode.as_str(),"wps"|"restic"),|expected|expected==mode),"detach runtime kind differs");
  let actual=inspect_registered_spec(&inspection,spec)?;
  ensure!(actual.binding==self.binding&&actual.family==self.family,"detach processor owner changed");
  if !cloud{return Ok(None)}
  self.prepare_runtime_transition_spec(w,spec,&mode,true,false).map(Some)
 }
 pub fn prepare_runtime_transition(&self,w:&cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config,old_mode:&str,old_cloud:bool,target_cloud:bool)->Result<RuntimeModeTransition>{self.prepare_runtime_transition_spec(w,&ProcessorRouteSpec::config(config)?,old_mode,old_cloud,target_cloud)}
 fn prepare_runtime_transition_spec(&self,w:&cloudsync_base::model::Workspace,spec:&ProcessorRouteSpec,old_mode:&str,old_cloud:bool,target_cloud:bool)->Result<RuntimeModeTransition>{
  ensure!(old_cloud!=target_cloud,"runtime transition requires existing registered owner and distinct cloud mode");
  self.verify_workspace_spec(w,spec)?;let registry=self.registry.as_ref().context("runtime transition registry absent")?;
  let owner=registry.registered_family_owner(&self.binding.owner_id,w,self.family)?;owner.verify_runtime_mode(old_mode,old_cloud)?;
  // Shared owner validates the permissible exact old→new shape before CF
  // side effects. Commit recreates this short proof under the same owner.
  let _pending=registry.begin_runtime_mode_transition(&owner,self,target_cloud)?;
  Ok(RuntimeModeTransition{binding:self.binding.clone(),registry:registry.clone(),old_mode:old_mode.into(),old_cloud,target_cloud})
 }
}
/// One common product admission route, independent of storage driver. A
/// successful fresh request is explicit and may not masquerade as reopen.
/// No backend network/processor setup occurs here. The caller must consume
/// the returned family route capability before opening its actual transport.
pub struct RegisteredWorkspaceRoute{
 registry:crate::workspaces::Registry,
 profile:String,root:std::path::PathBuf,state:std::path::PathBuf,mode:String,cloud:bool,
 family:ProcessorFamily,destination_scope:String,creation_checksum_seed:Option<cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility>,plan:WorkspaceRoutePlan,intent:WorkspaceRouteIntent,
}
enum WorkspaceRoutePlan{Fresh,Existing(ProcessorFamilyPreflight)}
#[derive(Clone,Copy,PartialEq,Eq)]enum WorkspaceRouteIntent{Owner,Auxiliary,Maintenance,Transition(bool)}
impl RegisteredWorkspaceRoute{
 pub fn preflight(profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,cloud:bool,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config,enroll:bool)->Result<Self>{
  Self::preflight_in(crate::workspaces::Registry::user()?,profile,root,state,mode,cloud,family,config,enroll)
 }
 #[doc(hidden)] pub fn preflight_in(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,cloud:bool,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config,enroll:bool)->Result<Self>{
  Self::preflight_spec(registry,profile,root,state,mode,cloud,family,&ProcessorRouteSpec::config(config)?,enroll)
 }
 /// Auxiliary caller does not choose or guess the registered cloud mode. It
 /// reads the actual registered mode, then uses ordinary shared preflight.
 pub fn preflight_shared_existing(profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config)->Result<Self>{
  Self::preflight_registered_intent(crate::workspaces::Registry::user()?,profile,root,state,mode,family,&ProcessorRouteSpec::config(config)?,WorkspaceRouteIntent::Auxiliary)
 }
 /// Explicit existing maintenance derives the actual registered cloud mode;
 /// it cannot create authority or authorize ordinary mismatched sync startup.
 pub fn preflight_registered_mode(profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config)->Result<Self>{
  Self::preflight_registered_intent(crate::workspaces::Registry::user()?,profile,root,state,mode,family,&ProcessorRouteSpec::config(config)?,WorkspaceRouteIntent::Maintenance)
 }
 #[cfg(debug_assertions)]
 #[doc(hidden)] pub fn preflight_registered_mode_in(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config)->Result<Self>{
  Self::preflight_registered_intent(registry,profile,root,state,mode,family,&ProcessorRouteSpec::config(config)?,WorkspaceRouteIntent::Maintenance)
 }
 pub fn preflight_runtime_transition(profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config,target_cloud:bool)->Result<Self>{
  Self::preflight_runtime_transition_in(crate::workspaces::Registry::user()?,profile,root,state,mode,family,config,target_cloud)
 }
 #[doc(hidden)] pub fn preflight_runtime_transition_in(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily,config:&cloudsync_store::remote_store::Config,target_cloud:bool)->Result<Self>{
  Self::preflight_registered_intent(registry,profile,root,state,mode,family,&ProcessorRouteSpec::config(config)?,WorkspaceRouteIntent::Transition(target_cloud))
 }
 pub fn preflight_native_client_transition(profile:&str,root:&std::path::Path,state:&std::path::Path,endpoint:&str,target_cloud:bool)->Result<Self>{
  Self::preflight_registered_intent(crate::workspaces::Registry::user()?,profile,root,state,"native",ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_client(endpoint)?,WorkspaceRouteIntent::Transition(target_cloud))
 }
 pub fn preflight_native_client_registered_mode(profile:&str,root:&std::path::Path,state:&std::path::Path,endpoint:&str)->Result<Self>{
  Self::preflight_registered_intent(crate::workspaces::Registry::user()?,profile,root,state,"native",ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_client(endpoint)?,WorkspaceRouteIntent::Maintenance)
 }
 pub fn preflight_shared_native_client_existing(profile:&str,root:&std::path::Path,state:&std::path::Path,endpoint:&str)->Result<Self>{
  Self::preflight_registered_intent(crate::workspaces::Registry::user()?,profile,root,state,"native",ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_client(endpoint)?,WorkspaceRouteIntent::Auxiliary)
 }
 fn preflight_registered_intent(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily,spec:&ProcessorRouteSpec,intent:WorkspaceRouteIntent)->Result<Self>{
  let cloud={let owner=registry.inspect_registered_family(profile,root,state,family)?;ensure!(owner.runtime_mode()==mode,"registered runtime kind differs");owner.cloud_enabled()};
  if let WorkspaceRouteIntent::Transition(target)=intent{ensure!(cloud!=target,"runtime mode transition requires a distinct target")}
  let mut route=Self::preflight_spec(registry,profile,root,state,mode,cloud,family,spec,false)?;route.intent=intent;Ok(route)
 }

 pub fn preflight_native_client(profile:&str,root:&std::path::Path,state:&std::path::Path,endpoint:&str,cloud:bool,enroll:bool)->Result<Self>{
  Self::preflight_spec(crate::workspaces::Registry::user()?,profile,root,state,"native",cloud,ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_client(endpoint)?,enroll)
 }
 #[cfg(any(test,feature="test-fixtures"))]
 #[doc(hidden)] pub fn preflight_native_client_in(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,endpoint:&str,cloud:bool,enroll:bool)->Result<Self>{
  Self::preflight_spec(registry,profile,root,state,"native",cloud,ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_client(endpoint)?,enroll)
 }
 #[cfg(any(test,feature="test-fixtures"))]
 #[doc(hidden)] pub fn preflight_native_server_in(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,enroll:bool)->Result<Self>{
  Self::preflight_spec(registry,profile,root,state,"native-server",false,ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_server()?,enroll)
 }
 pub fn preflight_native_server(profile:&str,root:&std::path::Path,state:&std::path::Path,enroll:bool)->Result<Self>{
  Self::preflight_spec(crate::workspaces::Registry::user()?,profile,root,state,"native-server",false,ProcessorFamily::CloudSync,&ProcessorRouteSpec::native_server()?,enroll)
 }
 fn preflight_spec(registry:crate::workspaces::Registry,profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,cloud:bool,family:ProcessorFamily,spec:&ProcessorRouteSpec,enroll:bool)->Result<Self>{
  spec.require_family(family)?;
  ensure!(!profile.is_empty(),"explicit profile required for workspace-family authority");
  let destination_scope=spec.scope.clone();
  let plan=if enroll{WorkspaceRoutePlan::Fresh}else{
   let owner=registry.inspect_registered_family(profile,root,state,family)?;
   owner.verify_runtime_mode(mode,cloud)?;
   WorkspaceRoutePlan::Existing(inspect_registered_spec(&owner,spec)?)
  };
  Ok(Self{registry,profile:profile.into(),root:std::path::absolute(root)?,state:std::path::absolute(state)?,mode:mode.into(),cloud,family,destination_scope,creation_checksum_seed:spec.creation_checksum_seed,plan,intent:WorkspaceRouteIntent::Owner})
 }
 /// For qualified special existing-owner openers (e.g. saved seed), retain
 /// the same actual Workspace and validate it rather than reopening/locking.
 /// Fresh enrollment cannot bypass its pending creation transaction this way.
 #[doc(hidden)] pub fn verify_existing(self,workspace:cloudsync_base::model::Workspace,config:&cloudsync_store::remote_store::Config)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily)>{
  ensure!(matches!(self.intent,WorkspaceRouteIntent::Owner|WorkspaceRouteIntent::Maintenance),"special opener cannot use auxiliary or transition intent");
  config.require_processor_family(self.family)?;
  ensure!(ProcessorRouteSpec::config(config)?.scope==self.destination_scope,"workspace transport/processor format binding changed after family preflight");
  let WorkspaceRoutePlan::Existing(preflight)=self.plan else{anyhow::bail!("special existing opener cannot consume fresh enrollment")};
  let verified={let owner=self.registry.registered_family_owner(&self.profile,&workspace,self.family)?;
    owner.verify_runtime_mode(&self.mode,self.cloud)?;
    let verified=load_registered(&owner,config)?;preflight.verify_locked(&verified)?;verified};
  Ok((workspace,verified))
 }
 /// Existing-only recovery/detach and saved-session entrypoints must reject
 /// a fresh request before touching paths, journals or provider state.
 /// Symmetry for first initialization callers: this only checks requested
 /// route shape; `.open` still requires actual fresh owner creation proof.
 pub fn require_fresh(&self)->Result<()>{ensure!(matches!(self.plan,WorkspaceRoutePlan::Fresh),"operation requires explicit fresh workspace enrollment");Ok(())}
 pub fn registered_cloud(&self)->Result<bool>{self.require_existing()?;Ok(self.cloud)}
 pub fn require_existing(&self)->Result<()>{
  ensure!(matches!(self.plan,WorkspaceRoutePlan::Existing(_)),"operation requires existing workspace-family authority");Ok(())
 }
 /// Bind the caller's operation/path arguments to this opaque preflight
 /// before any native preflight checks or route-specific side effects.
 pub fn require_requested(&self,root:&std::path::Path,state:&std::path::Path,mode:&str,cloud:bool,family:ProcessorFamily)->Result<()>{
  ensure!(std::path::absolute(root)?==self.root&&std::path::absolute(state)?==self.state&&mode==self.mode&&cloud==self.cloud&&family==self.family,"requested workspace route differs from family preflight");Ok(())
 }
 /// Shared existing owner for read-only auxiliaries; cannot enroll or issue
 /// a writer-family token. Native view uses same immutable role spec.
 /// Read-only endpoint observation for an already registered active owner.
 /// This method consumes explicit Auxiliary intent and cannot initialize state.
 pub fn open_control_observation(self,config:&cloudsync_store::remote_store::Config)->Result<OwnerControlObservation>{
  self.require_existing()?;ensure!(self.intent==WorkspaceRouteIntent::Auxiliary,"owner control observer requires explicit auxiliary intent");
  let spec=ProcessorRouteSpec::config(config)?;spec.require_family(self.family)?;
  ensure!(spec.scope==self.destination_scope,"owner control destination changed");
  let WorkspaceRoutePlan::Existing(preflight)=self.plan else{anyhow::bail!("owner control requires existing authority")};
  let inspection=self.registry.inspect_registered_family(&self.profile,&self.root,&self.state,self.family)?;
  inspection.verify_runtime_mode(&self.mode,self.cloud)?;
  let current=inspect_registered_spec(&inspection,&spec)?;
  ensure!(current.binding==preflight.binding&&current.family==preflight.family,"owner control preflight changed");
  let workspace=cloudsync_base::model::Workspace::open_shared(&self.root,&self.state)?;
  workspace.verify()?;inspection.verify_current()?;drop(inspection);
  let value=OwnerControlObservation{endpoint:owner_control_endpoint(&current.binding,self.family,&self.mode,self.cloud)?,
      workspace,registry:self.registry,profile:self.profile,root:self.root,state:self.state,mode:self.mode,cloud:self.cloud,
      family:self.family,scope:spec.scope,binding:current.binding};
  value.verify_current()?;Ok(value)
 }
 pub fn open_shared_existing(self,config:&cloudsync_store::remote_store::Config)->Result<cloudsync_base::model::Workspace>{self.open_shared_spec(&ProcessorRouteSpec::config(config)?)}
 pub fn open_shared_native_client_existing(self,endpoint:&str)->Result<cloudsync_base::model::Workspace>{self.open_shared_spec(&ProcessorRouteSpec::native_client(endpoint)?)}
 fn open_shared_spec(self,spec:&ProcessorRouteSpec)->Result<cloudsync_base::model::Workspace>{
  self.require_existing()?;ensure!(self.intent==WorkspaceRouteIntent::Auxiliary,"shared opener requires explicit auxiliary intent");spec.require_family(self.family)?;ensure!(spec.scope==self.destination_scope,"auxiliary transport binding changed");
  let WorkspaceRoutePlan::Existing(preflight)=self.plan else{anyhow::bail!("shared route requires existing authority")};
  let inspection=self.registry.inspect_registered_family(&self.profile,&self.root,&self.state,self.family)?;
  inspection.verify_runtime_mode(&self.mode,self.cloud)?;
  let current=inspect_registered_spec(&inspection,spec)?;
  ensure!(current.binding==preflight.binding&&current.family==preflight.family,"auxiliary family binding changed");
  let workspace=cloudsync_base::model::Workspace::open_shared(&self.root,&self.state)?;
  workspace.verify()?;inspection.verify_current()?;Ok(workspace)
 }
 pub fn require_requested_registered_mode(&self,root:&std::path::Path,state:&std::path::Path,mode:&str,family:ProcessorFamily)->Result<()>{
  self.require_existing()?;ensure!(self.intent==WorkspaceRouteIntent::Maintenance,"existing maintenance requires explicit registered-mode intent");self.require_requested(root,state,mode,self.cloud,family)
 }
 pub fn require_requested_transition(&self,root:&std::path::Path,state:&std::path::Path,mode:&str,target_cloud:bool,family:ProcessorFamily)->Result<()>{
  self.require_existing()?;ensure!(self.intent==WorkspaceRouteIntent::Transition(target_cloud)&&self.cloud!=target_cloud,"runtime transition target differs from explicit request");self.require_requested(root,state,mode,self.cloud,family)
 }
 pub fn open_for_runtime_transition(self,config:&cloudsync_store::remote_store::Config,target_cloud:bool)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily,RuntimeModeTransition)>{self.open_for_transition_spec(&ProcessorRouteSpec::config(config)?,target_cloud)}
 pub fn open_native_client_for_runtime_transition(self,endpoint:&str,target_cloud:bool)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily,RuntimeModeTransition)>{self.open_for_transition_spec(&ProcessorRouteSpec::native_client(endpoint)?,target_cloud)}
 fn open_for_transition_spec(self,spec:&ProcessorRouteSpec,target_cloud:bool)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily,RuntimeModeTransition)>{
  self.require_existing()?;ensure!(self.intent==WorkspaceRouteIntent::Transition(target_cloud)&&self.cloud!=target_cloud,"runtime transition target differs from explicit request");let old_mode=self.mode.clone();let old_cloud=self.cloud;
  let (workspace,verified)=self.open_spec(spec,None)?;let pending=verified.prepare_runtime_transition_spec(&workspace,spec,&old_mode,old_cloud,target_cloud)?;Ok((workspace,verified,pending))
 }
 fn require_owner_intent(&self)->Result<()>{ensure!(matches!(self.intent,WorkspaceRouteIntent::Owner|WorkspaceRouteIntent::Maintenance),"ordinary owner opener cannot consume auxiliary or transition intent");Ok(())}
 pub fn open(self,config:&cloudsync_store::remote_store::Config)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily)>{self.require_owner_intent()?;self.open_spec(&ProcessorRouteSpec::config(config)?,Some(config))}
 pub fn open_native_client(self,endpoint:&str)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily)>{self.require_owner_intent()?;self.open_spec(&ProcessorRouteSpec::native_client(endpoint)?,None)}
 pub fn open_native_server(self)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily)>{self.require_owner_intent()?;self.open_spec(&ProcessorRouteSpec::native_server()?,None)}
 fn open_spec(self,spec:&ProcessorRouteSpec,config:Option<&cloudsync_store::remote_store::Config>)->Result<(cloudsync_base::model::Workspace,VerifiedProcessorFamily)>{
  spec.require_family(self.family)?;
  ensure!(spec.scope==self.destination_scope&&spec.creation_checksum_seed==self.creation_checksum_seed,"workspace transport or creation seed changed after family preflight");
  match self.plan{
   WorkspaceRoutePlan::Fresh=>{
    let pending=self.registry.begin_fresh_family_registration(&self.profile,&self.root,&self.state,&self.mode,self.cloud,self.family)?;
    let verified={let owner=pending.fresh_owner()?;enroll_registered_spec_with_config(&owner,spec,config)?};
    let workspace=pending.commit(&verified)?;
    Ok((workspace,verified))
   }
   WorkspaceRoutePlan::Existing(preflight)=>{
    // Recheck the current registration and immutable state before acquiring
    // potentially creating exclusive lock handles. The actual writer owner
    // must then repeat the same proof before any backend work.
    {let inspection=self.registry.inspect_registered_family(&self.profile,&self.root,&self.state,self.family)?;
     inspection.verify_runtime_mode(&self.mode,self.cloud)?;
     let current=inspect_registered_spec(&inspection,spec)?;
     ensure!(current.binding==preflight.binding&&current.family==preflight.family,"preflight owner changed");}
    let workspace=cloudsync_base::model::Workspace::open(&self.root,&self.state)?;
    let verified={let owner=self.registry.registered_family_owner(&self.profile,&workspace,self.family)?;
      owner.verify_runtime_mode(&self.mode,self.cloud)?;
      let verified=load_registered_spec(&owner,spec)?;preflight.verify_locked(&verified)?;verified};
    Ok((workspace,verified))
   }
  }
 }
}
/// File-tree ingress/egress does not infer workspace authority from provider
/// names or a storage config. Raw transport is an explicit no-processor route;
/// existing registered auxiliary routes read actual immutable state without
/// acquiring a writer Workspace or creating any family state.
pub(crate) enum FileTreeFamilyScope{
 Raw{destination_scope:String},
 Registered{registry:crate::workspaces::Registry,profile:String,root:std::path::PathBuf,state:std::path::PathBuf,mode:String,preflight:ProcessorFamilyPreflight},
}
impl std::fmt::Debug for FileTreeFamilyScope{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.debug_struct("FileTreeFamilyScope").field("processor_enabled",&self.processor_enabled()).finish_non_exhaustive()}}
impl FileTreeFamilyScope{
 pub(crate) fn raw_transport(config:&cloudsync_store::remote_store::Config,explicit:bool)->Result<Self>{
  ensure!(explicit,"explicit --standalone-storage required for raw transport; workspace processor needs actual enrolled owner");
  config.require_processor_family(ProcessorFamily::CloudSync)?;
  ensure!(!config.options.keys().chain(config.credentials.keys()).any(|k|k.starts_with("transform_")||matches!(k.as_str(),"extension_rules"|"processor_policy"|"preprocessor")),"standalone raw transport refuses configured processor; explicit standalone processor enrollment required");
  ensure!(config.cloudsync_checksum_compatibility_seed.is_none(),"standalone raw transport refuses a registered checksum creation seed");
  Ok(Self::Raw{destination_scope:config.destination_fingerprint()?})
 }
 pub(crate) fn registered(profile:&str,root:&std::path::Path,state:&std::path::Path,mode:&str,config:&cloudsync_store::remote_store::Config)->Result<Self>{
  config.require_processor_family(ProcessorFamily::CloudSync)?;
  let registry=crate::workspaces::Registry::user()?;
  let owner=registry.inspect_registered_family(profile,root,state,ProcessorFamily::CloudSync)?;
  ensure!(owner.runtime_mode()==mode,"auxiliary runtime kind differs");
  let preflight=inspect_registered(&owner,config)?;
  let root=root.canonicalize()?;let state=state.canonicalize()?;drop(owner);
  Ok(Self::Registered{registry,profile:profile.into(),root,state,mode:mode.into(),preflight})
 }
 pub(crate) fn verify(&self,config:&cloudsync_store::remote_store::Config)->Result<()>{
  match self{
   Self::Raw{destination_scope}=>{let Self::Raw{destination_scope:actual}=Self::raw_transport(config,true)? else{unreachable!()};ensure!(&actual==destination_scope,"raw transport destination changed");}
   Self::Registered{registry,profile,root,state,mode,preflight}=>{
    preflight.require_cloudsync_config(config)?;
    let owner=registry.inspect_registered_family(profile,root,state,ProcessorFamily::CloudSync)?;
    ensure!(owner.runtime_mode()==mode,"auxiliary runtime kind changed");let actual=inspect_registered(&owner,config)?;
    ensure!(actual.binding==preflight.binding&&actual.family==preflight.family,"auxiliary processor owner changed");
   }
  }Ok(())
 }
 /// Auxiliary lifetime lease prevents profile retirement while it serves.
 /// Caller repeats scope verification after this possible lock creation.
 pub(crate) fn acquire_auxiliary(&self)->Result<Option<std::fs::File>>{
  match self{Self::Raw{..}=>Ok(None),Self::Registered{registry,profile,..}=>Ok(Some(registry.admit_desktop_auxiliary(profile)?))}
 }
 /// Keep auxiliary journal/cache paths outside the actual registered local
 /// workspace and index, including existing reparse ancestors.
 pub(crate) fn verify_auxiliary_state_destination(&self,path:&std::path::Path)->Result<()>{
  let candidate=cloudsync_base::model::proposed_path(path)?;
  if let Self::Registered{root,state,..}=self{
   ensure!(!candidate.starts_with(root)&&!candidate.starts_with(state)&&!root.starts_with(&candidate)&&!state.starts_with(&candidate),"auxiliary state/cache overlaps registered workspace authority");
  }else{
   // A raw session may reopen its own Serve/Mount journal. It must not be
   // pointed at (or inside) an existing processor-family workspace state.
   for parent in candidate.ancestors().take(64){
    let has_main=parent.join(cloudsync_workspace_state::DATABASE_FILE).try_exists()?;
    let has_witness=parent.join(cloudsync_workspace_state::AUTHORITY_WITNESS).try_exists()?;
    if !has_main&&!has_witness{continue}
    ensure!(has_main&&has_witness,"unqualified existing state evidence in auxiliary path");
    let (seal,_)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(parent,None,|_,_|Ok(()))?;
    ensure!(!seal.schema_modules.contains_key(MODULE),"raw auxiliary path overlaps processor-family authority");
   }
  }Ok(())
 }
 pub(crate) fn processor_enabled(&self)->bool{matches!(self,Self::Registered{..})}
}
#[cfg(test)]mod tests{
 use super::*;
 fn owner(name:&str)->Result<FamilyOwnerBinding>{FamilyOwnerBinding::from_verified_owner(name,"root-native","state-native",&blake3::hash(b"synthetic destination").to_hex().to_string())}
 #[test]fn actual_fresh_database_enrollment_read_only_runtime_and_no_family_change()->Result<()>{
  let dir=tempfile::tempdir()?;assert!(cloudsync_workspace_state::open_existing(dir.path()).is_err());
  assert!(!dir.path().join("state.db").exists());
  let mut c=cloudsync_workspace_state::open(dir.path())?;
  let b=owner("owner-a")?;
  assert!(load_bound_owner(&c,&b,ProcessorFamily::CloudSync,Some(ProcessorFamily::CloudSync)).is_err());
  let count:i64=c.query_row("SELECT count(*) FROM schema_versions WHERE module='processor_family'",[],|r|r.get(0))?;assert_eq!(count,0);
  let fresh=FreshProcessorEnrollment::from_fresh_owner(b.clone(),ProcessorFamily::CloudSync,Some(ProcessorFamily::CloudSync))?;
  let v=enroll_created_owner(&mut c,&fresh)?;v.cloudsync()?.verify_owner(&b)?;assert!(v.restic().is_err());
  let altered=FreshProcessorEnrollment::from_fresh_owner(b.clone(),ProcessorFamily::Restic,Some(ProcessorFamily::Restic))?;
  assert!(enroll_created_owner(&mut c,&altered).is_err());drop(c);
  let c=cloudsync_workspace_state::open_existing(dir.path())?;
  assert!(load_bound_owner(&c,&b,ProcessorFamily::Restic,Some(ProcessorFamily::Restic)).is_err());
  assert!(load_bound_owner(&c,&b,ProcessorFamily::CloudSync,Some(ProcessorFamily::Restic)).is_err());
  assert!(load_bound_owner(&c,&owner("different-owner")?,ProcessorFamily::CloudSync,Some(ProcessorFamily::CloudSync)).is_err());
  let v=load_bound_owner(&c,&b,ProcessorFamily::CloudSync,Some(ProcessorFamily::CloudSync))?;
  assert_eq!(v.family(),ProcessorFamily::CloudSync);assert!(v.restic().is_err());v.cloudsync()?.verify_owner(&b)?;
  Ok(())
 }
 #[cfg(windows)]
 #[test]fn actual_fresh_checksum_owner_seed_off_and_explicit_once()->Result<()>{
  use cloudsync_store::remote_store::Config;
  use crate::workspaces::Registry;
  use cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility as Mode;
  for (wire,mode) in [("off",Mode::Off),("rclone_md5_open_list_sha256",Mode::RcloneMd5OpenListSha256),("rclone_sha1_open_list_sha256",Mode::RcloneSha1OpenListSha256)]{
   let t=tempfile::tempdir()?;let parent=t.path().canonicalize()?;
   let root=parent.join("root");let state=parent.join("state");let remote=parent.join("remote");
   std::fs::create_dir(&root)?;std::fs::create_dir(&remote)?;
   let registry=Registry::owned_fixture(&t)?;
   let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":remote.to_string_lossy()},"cloudsync_checksum_compatibility_seed":wire}))?;
   let route=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"checksum-seed",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
   let (w,verified)=route.open(&cfg)?;
   verified.verify_fresh_authority_only(&w,&cfg)?;
   let b=crate::workspace_policy_binding::workspace_explorer_policy_binding(&w.root,&w.state)?;
   let (policy,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&b)?;
   let policy=policy.context("fresh policy absent")?;let split=split.context("fresh split absent")?;
   assert_eq!((policy.control_generation,policy.policy.revision(),split.revision(),split.checksum_compatibility()),(1,1,1,mode));
   let raw=serde_json::to_vec(&split)?;
   let mut changed=cfg.clone();changed.cloudsync_checksum_compatibility_seed=Some(if mode==Mode::Off{Mode::RcloneMd5OpenListSha256}else{Mode::Off});
   assert!(verified.verify_workspace_readonly(&w,&changed).is_err());
   drop(verified);drop(w);
   assert!(RegisteredWorkspaceRoute::preflight_in(registry.clone(),"checksum-seed",&root,&state,"direct",false,ProcessorFamily::CloudSync,&changed,false).is_err());
   let route=RegisteredWorkspaceRoute::preflight_in(registry,"checksum-seed",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,false)?;
   let(w,verified)=route.open(&cfg)?;assert!(!verified.was_fresh_enrollment());
   let(_,split)=crate::workspace_policy_state::inspect_owned_pair_readonly(&w,&b)?;
   assert_eq!(serde_json::to_vec(&split.context("reopened split absent")?)?,raw);
  }
  Ok(())
 }
 #[cfg(windows)]
 #[test]fn actual_registered_family_readonly_verification_does_not_enter_writer_or_recover_missing_main()->Result<()>{
  use std::{fs,collections::BTreeSet};
  use cloudsync_store::remote_store::Config;
  use crate::workspaces::Registry;
  let t=tempfile::tempdir()?;let parent=t.path().canonicalize()?;
  let root=parent.join("root");let state=parent.join("state");let remote=parent.join("remote");let foreign=parent.join("foreign");
  for d in [&root,&remote,&foreign]{fs::create_dir(d)?}
  let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
   "options":{"root":remote.to_string_lossy()}}))?;
  let route=RegisteredWorkspaceRoute::preflight_in(Registry::owned_fixture(&t)?,"readonly-family",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
  let(w,verified)=route.open(&cfg)?;
  let names=||->Result<BTreeSet<std::ffi::OsString>>{
   fs::read_dir(&w.state)?.map(|e|Ok(e?.file_name())).collect()
  };
  let main=w.state.join(cloudsync_workspace_state::DATABASE_FILE);let wal=w.state.join("state.db-wal");let shm=w.state.join("state.db-shm");
  let before=names()?;let main_before=fs::read(&main)?;
  verified.verify_workspace_readonly(&w,&cfg)?;
  let mut wrong=cfg.clone();wrong.options.insert("root".into(),foreign.to_string_lossy().into_owned());
  assert!(verified.verify_workspace_readonly(&w,&wrong).is_err());
  assert_eq!(names()?,before);assert_eq!(fs::read(&main)?,main_before);
  // Actual committed live WAL frames. Existing reader marks may update SHM,
  // but a pure observation must not create sidecars or change main/WAL data.
  let mut db=cloudsync_workspace_state::open_existing(&w.state)?;
  cloudsync_workspace_state::ensure_schema(&mut db,"readonly_family_fixture",1,|tx|{
   tx.execute_batch("CREATE TABLE readonly_family_fixture(value TEXT NOT NULL); INSERT INTO readonly_family_fixture VALUES('fixture');")?;Ok(())
  })?;
  assert!(wal.is_file()&&shm.is_file());
  let live_names=names()?;let main_before=fs::read(&main)?;let wal_before=fs::read(&wal)?;
  verified.verify_workspace_readonly(&w,&cfg)?;
  assert_eq!(names()?,live_names);assert_eq!(fs::read(&main)?,main_before);assert_eq!(fs::read(&wal)?,wal_before);
  drop(db);
  // A missing main with the same enrolled witness is HOLD, never a recovery
  // or new-family enrollment request. All material belongs to this TempDir.
  let kept=w.state.join("owned-state-fixture-kept.db");fs::rename(&main,&kept)?;
  let held_names=names()?;
  assert!(verified.verify_workspace_readonly(&w,&cfg).is_err());
  assert_eq!(names()?,held_names);assert!(!main.try_exists()?);assert!(kept.is_file());Ok(())
 }
 /// Registers a real sync root in a folder of its own, without any account.
 #[cfg(windows)]
 #[test]fn files_on_demand_root_opens_again_and_other_reparse_points_stay_refused()->Result<()>{
  use std::{fs,os::windows::fs::MetadataExt};
  use crate::{cloud,workspaces::Registry};
  use cloudsync_base::model;
  use cloudsync_store::remote_store::Config;
  struct Cleanup(std::path::PathBuf);
  impl Drop for Cleanup{fn drop(&mut self){if cloud::owned_root(&self.0).unwrap_or(false){let _=cloud::detach(&self.0,None,None);}}}
  cloud::expose_placeholders()?;
  let t=cloud::sync_root_tempdir("cs-family-cloud-")?;let base=t.path().canonicalize()?;
  let root=base.join("root");fs::create_dir(&root)?;let _cleanup=Cleanup(root.clone());
  let state=root.join(model::WORK).join(model::INTERNAL_INDEX);
  let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"wps","processor_family":"cloudsync"}))?;
  let registry=Registry::owned_fixture(&t)?;
  let route=|enroll|RegisteredWorkspaceRoute::preflight_in(registry.clone(),"cloud-root",&root,&state,"wps",true,ProcessorFamily::CloudSync,&cfg,enroll);
  let ordinary=model::ordinary_directory_full_identity(&root)?;
  let (w,_)=route(true)?.open(&cfg)?;
  let mut provider=cloud::Provider::start(&root,"http://127.0.0.1:9".into(),String::new())?;
  assert!(fs::symlink_metadata(&root)?.file_attributes()&0x400!=0&&cloud::is_local_excluded_path(&w.work));
  provider.disconnect()?;drop(provider);drop(w);
  // Every later start and the detach read the registration again.
  let (w,verified)=route(false)?.open(&cfg)?;verified.verify_workspace(&w,&cfg)?;drop((w,verified));
  assert!(!Registry::lock_detach_pair(&root,&state)?.unstarted);
  assert_eq!(model::workspace_root_full_identity(&root)?,ordinary);
  assert!(model::ordinary_directory_full_identity(&root).is_err());
  // A link to the very same root is not the root.
  let link=base.join("link");
  let made=std::process::Command::new("cmd.exe").args(["/d","/c","mklink","/J"]).arg(&link).arg(&root).output()?;
  assert!(made.status.success(),"test junction unavailable");
  assert!(model::workspace_root_full_identity(&link).is_err());
  fs::remove_dir(&link)?;
  cloud::detach(&root,None,None)?;
  assert_eq!(model::ordinary_directory_full_identity(&root)?,ordinary);
  let (w,_)=route(false)?.open(&cfg)?;w.verify()
 }
 #[test]fn actual_legacy_short_id_schema_is_held_not_rewritten()->Result<()>{
  let d=tempfile::tempdir()?;let mut db=cloudsync_workspace_state::open(d.path())?;
  let legacy=serde_json::json!({"owner_id":"legacy-owner","root_native":"legacy-root","state_native":"legacy-state","destination_scope":blake3::hash(b"legacy").to_hex().to_string()});
  let raw=serde_json::to_vec(&legacy)?;let digest=blake3::hash(&raw).to_hex().to_string();
  cloudsync_workspace_state::ensure_schema(&mut db,MODULE,1,|tx|{
    tx.execute_batch("CREATE TABLE processor_family_binding(id INTEGER PRIMARY KEY CHECK(id=1),owner BLOB NOT NULL,owner_b3 TEXT NOT NULL,family TEXT NOT NULL CHECK(family IN ('cloudsync','restic')));")?;
    tx.execute("INSERT INTO processor_family_binding VALUES(1,?1,?2,'cloudsync')",params![raw,digest])?;Ok(())
  })?;
  let binding=FamilyOwnerBinding::from_verified_owner("legacy-owner","legacy-root","legacy-state",&blake3::hash(b"legacy").to_hex().to_string())?;
  assert!(load_bound_owner(&db,&binding,ProcessorFamily::CloudSync,None).is_err());
  let fresh=FreshProcessorEnrollment::from_fresh_owner(binding,ProcessorFamily::CloudSync,None)?;
  assert!(enroll_created_owner(&mut db,&fresh).is_err());
  let stored:Vec<u8>=db.query_row("SELECT owner FROM processor_family_binding WHERE id=1",[],|r|r.get(0))?;
  assert_eq!(stored,raw);let version:i64=db.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0))?;assert_eq!(version,1);Ok(())
 }
 #[test]fn restic_scope_moves_only_for_the_same_owner_destination_and_family()->Result<()>{
  let scope=|name:&str|blake3::hash(name.as_bytes()).to_hex().to_string();
  let bind=|owner:&str,destination:&str|FamilyOwnerBinding::from_verified_owner(owner,"root-native","state-native",&scope(destination));
  let enrolled=|family|->Result<(tempfile::TempDir,Connection)>{
   let dir=tempfile::tempdir()?;let mut c=cloudsync_workspace_state::open(dir.path())?;
   enroll_created_owner(&mut c,&FreshProcessorEnrollment::from_fresh_owner(bind("owner","destination")?,family,Some(family))?)?;Ok((dir,c))
  };
  let row=|c:&Connection|->Result<(Vec<u8>,String,String)>{Ok(c.query_row("SELECT owner,owner_b3,family FROM processor_family_binding",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?)};
  let new=bind("owner","destination with format")?;
  let (_dir,mut c)=enrolled(ProcessorFamily::Restic)?;let before=row(&c)?;
  for other in [bind("other owner","destination")?,bind("owner","other destination")?]{
   assert!(replace_restic_scope(&mut c,&other,&new).is_err());assert_eq!(row(&c)?,before);
  }
  replace_restic_scope(&mut c,&bind("owner","destination")?,&new)?;
  load_bound_owner(&c,&new,ProcessorFamily::Restic,Some(ProcessorFamily::Restic))?;
  let moved=row(&c)?;
  assert!(replace_restic_scope(&mut c,&bind("owner","destination")?,&new).is_err());assert_eq!(row(&c)?,moved);
  let (_dir,mut c)=enrolled(ProcessorFamily::CloudSync)?;let before=row(&c)?;
  assert!(replace_restic_scope(&mut c,&bind("owner","destination")?,&new).is_err());assert_eq!(row(&c)?,before);Ok(())
 }
 #[test]fn actual_restic_family_reopen_only_native_password_and_no_cloudsync()->Result<()>{
  let dir=tempfile::tempdir()?;let mut c=cloudsync_workspace_state::open(dir.path())?;let b=owner("restic-owner")?;
  let fresh=FreshProcessorEnrollment::from_fresh_owner(b.clone(),ProcessorFamily::Restic,Some(ProcessorFamily::Restic))?;
  let v=enroll_created_owner(&mut c,&fresh)?;assert!(v.cloudsync().is_err());let route=v.restic()?;
  assert!(route.require_native_password("").is_err());route.require_native_password("synthetic-password")?;route.verify_owner(&b)?;
  drop(c);let c=cloudsync_workspace_state::open_existing(dir.path())?;
  assert!(load_bound_owner(&c,&b,ProcessorFamily::CloudSync,Some(ProcessorFamily::CloudSync)).is_err());
  assert!(load_bound_owner(&c,&b,ProcessorFamily::Restic,Some(ProcessorFamily::Restic))?.cloudsync().is_err());Ok(())
 }
 #[cfg(windows)]
 #[test]fn repair_legacy_cloudsync_binding_enrolls_missing_row_and_holds_conflict()->Result<()>{
  use std::fs;
  use crate::workspaces::Registry;
  use cloudsync_store::remote_store::Config;
  let t=tempfile::tempdir()?;
  let root=t.path().join("root");let state=t.path().join("state");
  fs::create_dir(&root)?;fs::create_dir(&state)?;
  let reg=Registry::owned_fixture(&t)?;
  reg.register("legacy-wps",&root,&state,"wps",false)?;
  let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"wps","processor_family":"cloudsync"}))?;
  // Before repair, existing route preflight must refuse because state.db has no processor_family binding
  assert!(RegisteredWorkspaceRoute::preflight_in(reg.clone(),"legacy-wps",&root,&state,"wps",false,ProcessorFamily::CloudSync,&cfg,false).is_err());
  // Repair creates the exact v2 binding once
  assert!(repair_legacy_cloudsync_binding(&reg,"legacy-wps",Some(&cfg),None)?);
  // Second repair is idempotent and returns false
  assert!(!repair_legacy_cloudsync_binding(&reg,"legacy-wps",Some(&cfg),None)?);
  // Normal preflight now succeeds without enroll flag
  let route=RegisteredWorkspaceRoute::preflight_in(reg.clone(),"legacy-wps",&root,&state,"wps",false,ProcessorFamily::CloudSync,&cfg,false)?;
  let (w,verified)=route.open(&cfg)?;
  verified.verify_workspace(&w,&cfg)?;
  drop((w,verified));
  // Conflicting config must fail closed rather than overwrite the binding
  let other_cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":t.path().to_string_lossy()}}))?;
  assert!(repair_legacy_cloudsync_binding(&reg,"legacy-wps",Some(&other_cfg),None).is_err());
  Ok(())
 }
}
