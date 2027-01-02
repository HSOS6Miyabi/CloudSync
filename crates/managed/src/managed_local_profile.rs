
 //! Explicit managed-local application profile (new repository only).
 //! Manual operations, not an ordinary Direct/CFAPI sync daemon.
 use anyhow::{ensure,Context,Result};
 use serde::{Serialize,Deserialize};
 use std::{fs,io::{Read,Write},path::{Path,PathBuf}};
 use zeroize::Zeroizing;
 use cloudsync_base::{allow_roots::Binding,logical_object::{PlainNaming,StreamMode},model::valid_path};
 use crate::local_managed_repository::{Authority,LocalManagedRepository,CatalogKey,PutOutcome,CurrentReadFailure};
 use cloudsync_formats::{repository_key_codec::{PublicParameters,KeySuite},streaming_object::{self,Limits,VerifiedObject}};
 use wps365_sdk::transform::{ExpectedLogical,RcloneCrypt};
 use cloudsync_base::managed_local_security as security;
 #[path="managed_family_lease.rs"] mod managed_family_lease;
 pub use managed_family_lease::{ManagedFamilyLease,ManagedFamilyPreflight};
 use std::sync::Arc;
 #[path="managed_selection_tree.rs"] mod managed_selection_tree;
 #[path="managed_fresh_local_export.rs"] mod managed_fresh_local_export;
 #[path="managed_workspace_tree.rs"] mod managed_workspace_tree;
 pub use managed_workspace_tree::{ManagedWorkspaceContext,ManagedWorkspaceSelectionDraft,ManagedWorkspaceSelectionPreview,ManagedWorkspacePresenceCounts,ManagedWorkspaceSelectionCounts};
 #[path="managed_selection_preview.rs"] mod managed_selection_preview;
 pub use managed_selection_preview::{ManagedSelectionContext,ManagedSelectionDraft,ManagedSelectionPreview,SelectionCounts};
 #[path="managed_selection_draft_store.rs"] mod managed_selection_draft_store;
 pub use managed_selection_draft_store::{ManagedStoredSelectionDraft,ManagedSelectionDraftStatus};
use cloudsync_engine::thumbnail_source::ThumbnailServer;
 const CONFIG_LIMIT:usize=64*1024;
 const DATA_LIMIT:u64=1024*1024*1024;
 const STORED_LIMIT:u64=DATA_LIMIT+64*1024*1024;
 pub const MASTER_ENV:&str="CLOUDSYNC_MANAGED_MASTER";
 #[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(rename_all="snake_case")]
 pub enum Compression{Raw,Gzip,Zstd}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 struct PublicProfile{schema:u32,mode:String,binding:Binding,repo_id:String,parameters:PublicParameters,compression:Compression,content_crypt:bool}
 #[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
 struct Profile{schema:u32,mode:String,workspace:PathBuf,workspace_id:String,repository:PathBuf,repository_id:String,state_id:String,public:PublicProfile}
 pub enum Action{
  Init{workspace:PathBuf,repository:PathBuf,compression:Compression,content_crypt:bool},
  Attach{workspace:PathBuf,repository:PathBuf},
  List,
  SyncOnce,
  SyncOnceWithPreviews,
  Put{path:String,expected:u64},
  Get{path:String},
  MakeDirectory{path:String,expected:u64},
  Rename{from:String,to:String,expected:u64},
  Delete{path:String,expected:u64},
  History{generation:u64,id:String,output:String},
  Proposal{id:String,output:String},
 }
 fn limits()->Limits{Limits{max_logical:DATA_LIMIT,max_stored:STORED_LIMIT,max_metadata:256*1024}}
 fn random_id()->Result<String>{let mut b=[0u8;32];getrandom::fill(&mut b).map_err(|_|anyhow::anyhow!("secure random ID unavailable"))?;Ok(blake3::Hash::from_bytes(b).to_hex().to_string())}
 fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
 fn secret()->Result<Zeroizing<String>>{let s=Zeroizing::new(std::env::var(MASTER_ENV).map_err(|_|anyhow::anyhow!("managed profile shared master required"))?);#[cfg(windows)]std::env::remove_var(MASTER_ENV);ensure!(!s.is_empty()&&s.len()<=1024,"invalid shared master");Ok(s)}
 fn empty(p:&Path)->Result<()>{ensure!(fs::read_dir(p)?.next().is_none(),"new managed workspace must be empty");Ok(())}
 fn volume(id:&str)->&str{id.split(':').next().unwrap_or("")}
 fn disjoint(a:&Path,b:&Path)->bool{let a=a.to_string_lossy().to_lowercase();let b=b.to_string_lossy().to_lowercase();let(a,b)=(Path::new(&a),Path::new(&b));!a.starts_with(b)&&!b.starts_with(a)}
 fn state_path(state:&Path)->PathBuf{state.join("profile.json")}
 fn public_path(repo:&Path)->PathBuf{repo.join("managed-profile-public.json")}
 fn read_json<T:serde::de::DeserializeOwned>(p:&Path)->Result<T>{let m=security::ordinary(p,false)?;ensure!(m.len()<=CONFIG_LIMIT as u64,"profile metadata too large");let mut v=Vec::new();security::open_regular_read(p)?.take(CONFIG_LIMIT as u64+1).read_to_end(&mut v)?;ensure!(v.len()<=CONFIG_LIMIT,"profile metadata too large");Ok(serde_json::from_slice(&v)?)}
 fn write_new<T:Serialize>(p:&Path,value:&T)->Result<()>{
  let v=serde_json::to_vec_pretty(value)?;ensure!(v.len()<=CONFIG_LIMIT,"profile metadata too large");let mut f=fs::OpenOptions::new().create_new(true).write(true).open(p)?;f.write_all(&v)?;f.sync_all()?;Ok(())
 }
 fn public_valid(p:&PublicProfile)->Result<()>{ensure!(p.schema==1&&p.mode=="managed_local_v1"&&opaque(&p.repo_id)&&p.parameters.scheme==1&&p.parameters.key_version==1&&p.parameters.salt!=[0;32],"unsupported managed profile format");ensure!(p.binding==Binding::new("managed-local",&p.repo_id,&p.repo_id).map_err(|_|anyhow::anyhow!("invalid binding"))?,"profile repository binding mismatch");Ok(())}
 // Key availability is independent of the active write recipe. Managed v1 has
// exactly one supported configured master/content-key version. The authenticated
// record controls whether the read path actually decrypts; unknown versions are rejected
// by KeySuite's manifest decoder, not guessed. The current write/recovery policy is unchanged.
struct Keys{catalog:CatalogKey,manifest:KeySuite,content:RcloneCrypt,binding:Binding,parameters:PublicParameters}
impl Keys{
 fn write_content(&self,p:&PublicProfile)->Option<&RcloneCrypt>{p.content_crypt.then_some(&self.content)}
 // Only validates the existing legacy route; this is not an activation or
 // authority grant. Callers must first freeze/compare the exact legacy recipe.
 fn legacy_content_for_recipe(&self,p:&PublicProfile,r:&cloudsync_base::processor_policy::ManagedWriteRecipe)->Result<Option<&RcloneCrypt>>{
  ensure!(p.binding==self.binding&&p.parameters==self.parameters&&r.binding==p.binding&&r.policy_revision==1&&r.content_crypt==p.content_crypt,"legacy recipe/profile mismatch");
  let requested=match p.compression{Compression::Raw=>StreamMode::Raw,Compression::Gzip=>StreamMode::Gzip,Compression::Zstd=>StreamMode::Zstd};
  ensure!(r.requested==requested,"legacy recipe compression mismatch");
  if r.content_crypt{ensure!(self.parameters.key_version==1&&r.key_version==Some(self.parameters.key_version)&&r.naming==PlainNaming::RcloneBinSuffix,"legacy recipe key version or naming mismatch");}
  else{ensure!(r.key_version.is_none()&&r.naming==PlainNaming::RcloneNoSuffix,"legacy clear recipe key or naming mismatch");}
  Ok(self.write_content(p))
 }
 fn content_for_write_recipe(&self,p:&PublicProfile,r:&cloudsync_base::processor_policy::ManagedWriteRecipe,active_policy_revision:Option<u64>)->Result<Option<&RcloneCrypt>>{
  let Some(rev)=active_policy_revision else{
   return self.legacy_content_for_recipe(p,r);
  };
  ensure!(rev>0&&p.binding==self.binding&&p.parameters==self.parameters&&r.binding==p.binding&&r.policy_revision==rev.checked_add(1).context("recipe revision overflow")?,"active recipe/profile mismatch");
  if r.content_crypt{
   ensure!(self.parameters.key_version==1&&r.key_version==Some(self.parameters.key_version)&&r.naming==PlainNaming::RcloneBinSuffix,"active encrypted recipe key version or naming mismatch");
   Ok(Some(&self.content))
  }else{
   ensure!(r.key_version.is_none()&&r.naming==PlainNaming::RcloneNoSuffix,"active clear recipe key or naming mismatch");
   Ok(None)
  }
 }
 fn read_content(&self)->Option<&RcloneCrypt>{Some(&self.content)}
}
 fn keys(p:&PublicProfile,master:&str)->Result<Keys>{public_valid(p)?;Ok(Keys{catalog:CatalogKey::new(master,&p.parameters,&p.binding,&p.repo_id)?,manifest:KeySuite::new(master,&p.parameters,&p.binding)?,content:RcloneCrypt::new(master,None)?,binding:p.binding.clone(),parameters:p.parameters.clone()})}
 struct ProfileAuthority{family:Option<Arc<ManagedFamilyLease>>,workspace:PathBuf,workspace_id:String,repo:PathBuf,repo_id:String,binding:Binding,state:Option<(PathBuf,String)>,allow_init:bool}
 impl ProfileAuthority{
  fn work_ok(&self)->Result<()>{if let Some(family)=&self.family{family.verify_owner()?;}ensure!(security::identity(&self.workspace,true)?==self.workspace_id,"workspace identity changed");if let Some((path,id))=&self.state{security::private_dir(path)?;ensure!(security::identity(path,true)?==*id,"state identity changed");}Ok(())}
  fn scope(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.binding&&opaque(id)&&valid_path(path)&&!cloudsync_base::local_apply_contract::reserved(path)&&self.work_ok().is_ok()}
 }
 impl Authority for ProfileAuthority{
  fn root(&self,b:&Binding,id:&str,path:&Path)->bool{b==&self.binding&&id==self.repo_id&&path==self.repo&&self.work_ok().is_ok()&&(if self.allow_init&&fs::symlink_metadata(path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){security::local_ntfs(path).is_ok()}else{security::private_dir(path).is_ok()})}
  fn local_atomic(&self,p:&Path)->bool{p==self.repo&&security::local_ntfs(p).is_ok()}
  fn create_repository_root(&self,p:&Path)->Result<()>{ensure!(self.allow_init&&p==self.repo,"repository creation not authorized");self.work_ok()?;security::create_private(p)}
  fn object(&self,b:&Binding,id:&str,p:&str)->bool{self.scope(b,id,p)}
  fn directory(&self,b:&Binding,id:&str,p:&str)->bool{self.scope(b,id,p)}
  fn history(&self,b:&Binding,id:&str,p:&str)->bool{self.scope(b,id,p)}
  fn catalog(&self,b:&Binding)->bool{b==&self.binding&&self.work_ok().is_ok()}
  fn all_packs(&self,b:&Binding)->bool{self.catalog(b)}
  fn preview_root(&self,b:&Binding,repo_id:&str)->bool{!self.allow_init&&self.state.is_some()&&self.root(b,repo_id,&self.repo)&&self.catalog(b)&&self.all_packs(b)}
 }
 fn profile_authority_impl(family:Option<Arc<ManagedFamilyLease>>,workspace:PathBuf,repo:PathBuf,p:&PublicProfile,state:Option<(PathBuf,String)>,allow_init:bool)->Result<ProfileAuthority>{
  if let Some(family)=&family {
   family.verify_owner()?;
   ensure!(family.workspace().root==workspace && family.repository()==repo,"managed authority scope differs from family binding");
   if let Some((path,_))=&state {ensure!(family.workspace().state==*path,"managed state differs from family owner");}
  } else {ensure!(cfg!(test),"missing registered family authority");}
  let id=security::identity(&workspace,true)?;Ok(ProfileAuthority{family,workspace,workspace_id:id,repo,repo_id:p.repo_id.clone(),binding:p.binding.clone(),state,allow_init})
 }
 #[cfg(test)]
 fn profile_authority(workspace:PathBuf,repo:PathBuf,p:&PublicProfile,state:Option<(PathBuf,String)>,allow_init:bool)->Result<ProfileAuthority>{profile_authority_impl(None,workspace,repo,p,state,allow_init)}
 fn validate_locations(workspace:&Path,repo:&Path,state:&Path)->Result<()>{
  ensure!(disjoint(workspace,repo)&&disjoint(workspace,state)&&disjoint(repo,state),"workspace, repository and state must be separate");
  let parent=state.parent().context("state parent")?;let workspace_id=security::identity(workspace,true)?;let parent_id=security::identity(parent,true)?;
  ensure!(volume(&workspace_id)==volume(&parent_id),"workspace and state need same local NTFS volume for no-clobber materialization");Ok(())
 }
 fn new_profile_state(state:&Path,workspace:PathBuf,repo:PathBuf,p:PublicProfile)->Result<Profile>{
  security::create_private(state)?;security::create_private(&state.join("stage"))?;let config=Profile{schema:1,mode:"managed_local_v1".into(),workspace_id:security::identity(&workspace,true)?,repository_id:security::identity(&repo,true)?,state_id:security::identity(state,true)?,workspace,repository:repo,public:p};write_new(&state_path(state),&config)?;Ok(config)
 }
 fn new_registered_profile_state(lease:&ManagedFamilyLease,p:PublicProfile)->Result<Profile>{
  lease.verify_owner()?;
  let state=&lease.workspace().state;let workspace=&lease.workspace().root;let repo=lease.repository();
  security::private_dir(state)?;
  security::create_private(&state.join("stage"))?;
  let config=Profile{schema:1,mode:"managed_local_v1".into(),workspace_id:security::identity(workspace,true)?,repository_id:security::identity(repo,true)?,state_id:security::identity(state,true)?,workspace:workspace.clone(),repository:repo.to_path_buf(),public:p};
  lease.verify_profile_paths(workspace,state,repo)?;
  write_new(&state_path(state),&config)?;Ok(config)
 }
 fn profile_info(p:&Profile,g:u64)->serde_json::Value{serde_json::json!({"mode":p.mode,"repository_id":p.public.repo_id,"generation":g,"compression":p.public.compression,"content_crypt":p.public.content_crypt,"workspace":p.workspace,"repository":p.repository})}
 // Retain the existing unique TempDir cleanup, but never use its default-owner
 // directory for private content. Drop leaf/outer leases before the TempDir,
 // while still holding the known private stage parent.
 struct ManagedStage { path:PathBuf,_leaf:fs::File,_outer:fs::File,_container:tempfile::TempDir,_parent:fs::File }
 impl ManagedStage { fn path(&self)->&Path{&self.path} }
 fn stage_dir(state:&Path)->Result<ManagedStage>{
  security::private_dir(state)?;
  let parent=state.join("stage");security::private_dir(&parent)?;
  let parent_lease=security::hold_managed_operation_directory(&parent)?;
  security::private_dir(&parent)?;
  let container=tempfile::Builder::new().prefix("operation-").tempdir_in(&parent)?;
  let outer_lease=security::hold_managed_operation_directory(container.path())?;
  let path=container.path().join("private");security::create_private(&path)?;
  let leaf_lease=security::hold_managed_operation_directory(&path)?;
  security::private_dir(&path)?;
  Ok(ManagedStage{path,_leaf:leaf_lease,_outer:outer_lease,_container:container,_parent:parent_lease})
 }
 fn existing_profile_registered(lease:&ManagedFamilyLease)->Result<(PathBuf,Profile)>{
  lease.verify_owner()?;let state=&lease.workspace().state;
  let state=security::existing_dir(state)?;security::private_dir(&state)?;let p:Profile=read_json(&state_path(&state))?;
  ensure!(p.schema==1&&p.mode=="managed_local_v1"&&security::identity(&state,true)?==p.state_id,"managed profile identity mismatch");public_valid(&p.public)?;
  let workspace=security::existing_dir(&p.workspace)?;let repo=security::existing_dir(&p.repository)?;ensure!(workspace==p.workspace&&repo==p.repository,"managed profile root path changed");
  ensure!(security::identity(&workspace,true)?==p.workspace_id&&security::identity(&repo,true)?==p.repository_id,"managed profile root replaced");
  lease.verify_profile_paths(&workspace,&state,&repo)?;security::private_dir(&repo)?;validate_locations(&workspace,&repo,&state)?;let pub_disk:PublicProfile=read_json(&public_path(&repo))?;ensure!(pub_disk==p.public,"repository public descriptor changed");Ok((state,p))
 }
 /// State-only public legacy entry is not a processor admission.
 pub fn run(_state:&Path,_action:Action)->Result<serde_json::Value>{anyhow::bail!("registered CloudSync family route required")}
 pub fn run_registered(preflight:ManagedFamilyPreflight,action:Action)->Result<serde_json::Value>{
  match action{
   Action::Init{workspace,repository,compression,content_crypt}=>{
    preflight.require_ordinary_creation(true)?;
    let workspace=security::existing_dir(&workspace)?;let repo=security::new_path(&repository)?;
    ensure!(workspace==preflight.root()&&repo==preflight.repository(),"managed initialization differs from registered destination");
    let master=secret()?;let id=random_id()?;let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("invalid repository ID"))?,repo_id:id,parameters:PublicParameters::generate(1)?,compression,content_crypt};
    let k=keys(&public,&master)?;drop(master);
    let lease=Arc::new(preflight.open()?);lease.require_creation(true)?;
    let state=lease.workspace().state.clone();
    ensure!(fs::symlink_metadata(state_path(&state)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"managed profile already exists or inaccessible");
    let a=profile_authority_impl(Some(lease.clone()),workspace,repo.clone(),&public,Some((state.clone(),security::identity(&state,true)?)),true)?;
    let object=LocalManagedRepository::initialize(&repo,public.binding.clone(),&public.repo_id,&a)?;
    let genesis=object.initialize_catalog(&k.catalog)?;write_new(&public_path(&repo),&public)?;
    let p=new_registered_profile_state(&lease,public)?;Ok(profile_info(&p,genesis.generation()))
   },
   Action::Attach{workspace,repository}=>{
    preflight.require_ordinary_creation(false)?;
    let workspace=security::existing_dir(&workspace)?;let repo=security::existing_dir(&repository)?;
    ensure!(workspace==preflight.root()&&repo==preflight.repository(),"managed attach differs from registered destination");
    security::private_dir(&repo)?;
    let master=secret()?;let public:PublicProfile=read_json(&public_path(&repo))?;let k=keys(&public,&master)?;drop(master);
    // Read-only scoped qualification of the authenticated catalog, before
    // creating the family owner. No repository/catalog handle escapes it.
    qualify_attach_catalog(&repo,&public,&k.catalog)?;
    let native_repo=security::identity(&repo,true)?;
    let lease=Arc::new(preflight.open()?);lease.require_creation(false)?;
    let state=lease.workspace().state.clone();lease.verify_profile_paths(&workspace,&state,&repo)?;
    ensure!(security::identity(&repo,true)?==native_repo&&read_json::<PublicProfile>(&public_path(&repo))?==public,"managed attach descriptor changed after preflight");
    ensure!(fs::symlink_metadata(state_path(&state)).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"managed profile already exists or inaccessible");
    let a=profile_authority_impl(Some(lease.clone()),workspace,repo.clone(),&public,Some((state.clone(),security::identity(&state,true)?)),false)?;
    let object=LocalManagedRepository::open(&repo,public.binding.clone(),&public.repo_id,&a)?;
    let g=object.catalog_latest(&k.catalog)?;ensure!(g>0,"repository has no authenticated genesis");object.read_catalog(g,&k.catalog)?;
    let p=new_registered_profile_state(&lease,public)?;Ok(profile_info(&p,g))
   },
   other=>ManagedSession::open_registered(preflight.open_existing()?)?.execute(other),
  }
 }
 // This narrowly scoped observation neither grants a family capability nor
 // exposes a repository handle. It exists only to authenticate the existing
 // destination before any fresh registration or state creation occurs.
 fn qualify_attach_catalog(repo:&Path,p:&PublicProfile,key:&CatalogKey)->Result<()>{
  struct Probe<'p>{repo:&'p Path, id:String, p:&'p PublicProfile}
  impl Authority for Probe<'_>{
   fn root(&self,b:&Binding,id:&str,path:&Path)->bool{b==&self.p.binding&&id==self.p.repo_id&&path==self.repo&&security::private_dir(path).is_ok()&&security::identity(path,true).is_ok_and(|v|v==self.id)}
   fn local_atomic(&self,path:&Path)->bool{path==self.repo&&security::local_ntfs(path).is_ok()}
   fn create_repository_root(&self,_:&Path)->Result<()>{anyhow::bail!("attach qualification is read only")}
   fn catalog(&self,b:&Binding)->bool{b==&self.p.binding&&self.root(b,&self.p.repo_id,self.repo)}
  }
  let scope=Probe{repo,id:security::identity(repo,true)?,p};
  let object=LocalManagedRepository::open(repo,p.binding.clone(),&p.repo_id,&scope)?;
  let generation=object.catalog_latest(key)?;ensure!(generation>0,"repository has no authenticated genesis");
  object.read_catalog(generation,key)?;Ok(())
 }
 /// Explicit detached standard raw export profiles. Neither changes the
 /// existing Managed profile schema nor activates a sync processor.
 #[derive(Clone, Copy, Debug, PartialEq, Eq)]
 pub enum FreshRawExportPartProfile { Legacy64KiB, Standard4MiB }
 #[derive(Debug, Serialize, PartialEq, Eq)]
 #[serde(tag="status", rename_all="snake_case")]
 enum FreshRawExportResult {
  CommittedRaw { marker_id:String, wire_digest:String, wire_bytes:u64 },
  UncertainAfterAttempt,
 }
 /// Report from the separate manual detached export. The catalog and
 /// automatic sync remain untouched; this is not a catalog/layout grant.
 #[derive(Debug, Serialize, PartialEq, Eq)]
 pub struct FreshRawExportReport {
  #[serde(flatten)] result:FreshRawExportResult,
  catalog_attached:bool,
  automatic_sync:bool,
 }
 impl FreshRawExportReport {
  pub fn committed(&self)->bool { matches!(&self.result,FreshRawExportResult::CommittedRaw{..}) }
  fn from_outcome(outcome:cloudsync_formats::large_file_chunk_external_root_v2::writer::FreshLocalOutcomeV2)->Self {
   use cloudsync_formats::large_file_chunk_external_root_v2::writer::FreshLocalOutcomeV2 as O;
   let result=match outcome {
    O::CommittedRaw{marker_id,wire_digest,wire_bytes}=>FreshRawExportResult::CommittedRaw{marker_id,wire_digest,wire_bytes},
    O::UncertainAfterAttempt=>FreshRawExportResult::UncertainAfterAttempt,
   };
   Self{result,catalog_attached:false,automatic_sync:false}
  }
 }
 fn canonical_fresh_export_dir(path:&Path)->Result<(PathBuf,cloudsync_formats::large_file_chunk_local::RootLease)>{
  use std::path::Component;
  ensure!(path.is_absolute()&&path.components().all(|c| !matches!(c,Component::CurDir|Component::ParentDir)),
   "fresh export requires an absolute ordinary directory");
  for ancestor in path.ancestors(){security::ordinary(ancestor,true)?;}
  let id=security::identity(path,true)?;
  let canonical=security::existing_dir(path)?;
  let lease=cloudsync_formats::large_file_chunk_local::RootLease::open(&canonical)?;
  for ancestor in path.ancestors(){security::ordinary(ancestor,true)?;}
  ensure!(security::identity(&canonical,true)?==id&&security::identity(path,true)?==id,
   "fresh export directory identity changed during canonicalization");
  lease.verify()?;
  Ok((canonical,lease))
 }
 /// Additive separate one-shot manual operation only. Existing private raw
 /// profile, fresh direct ASCII leaf, current generation and empty dedicated
 /// owned standard Local output/journal required. No replacement or replay.
 pub fn run_fresh_raw_export(state:&Path,path:&str,expected:u64,root:&Path,journal:&Path,
  profile:FreshRawExportPartProfile,max_operation_bytes:u64,execute:bool)->Result<FreshRawExportReport>{
  ensure!(execute&&expected>0&&max_operation_bytes>0&&valid_path(path)&&!path.contains('/')&&path.is_ascii()&&!reserved_index(path),
   "fresh raw export requires explicit execute, valid scope, generation and quota");
  anyhow::bail!("registered CloudSync family route required")
 }
 pub fn run_fresh_raw_export_registered(lease:ManagedFamilyLease,path:&str,expected:u64,root:&Path,journal:&Path,profile:FreshRawExportPartProfile,max_operation_bytes:u64,execute:bool)->Result<FreshRawExportReport>{
  ensure!(execute&&expected>0&&max_operation_bytes>0&&valid_path(path)&&!path.contains('/')&&path.is_ascii()&&!reserved_index(path),"fresh raw export requires explicit execute, valid scope, generation and quota");
  lease.require_existing()?;
  let (root,root_lease)=canonical_fresh_export_dir(root)?;
  let (journal,journal_lease)=canonical_fresh_export_dir(journal)?;
  use cloudsync_formats::large_file_chunk_external_root_v2::FreshLocalPartProfileV2 as P;
  let part_profile=match profile {FreshRawExportPartProfile::Legacy64KiB=>P::Legacy64KiB,
   FreshRawExportPartProfile::Standard4MiB=>P::Standard4MiB};
  let master=secret()?;
  let outcome=managed_fresh_local_export::run_registered_owned(Arc::new(lease),master,path,expected,&root,&journal,part_profile,max_operation_bytes)?;
  // These external explicit root leases bridge source canonicalization and
  // the real helper. A late failure must never invite replay of an attempt.
  let outcome=if root_lease.verify().is_ok()&&journal_lease.verify().is_ok(){outcome}else{
   cloudsync_formats::large_file_chunk_external_root_v2::writer::FreshLocalOutcomeV2::UncertainAfterAttempt
  };
  Ok(FreshRawExportReport::from_outcome(outcome))
 }
 #[cfg(test)]
 #[test]
 fn fresh_raw_export_report_and_explicit_gate_are_distinct_from_catalog(){
  use cloudsync_formats::large_file_chunk_external_root_v2::writer::FreshLocalOutcomeV2 as O;
  let committed=FreshRawExportReport::from_outcome(O::CommittedRaw{
   marker_id:"fixture-marker".into(),wire_digest:"fixture-wire".into(),wire_bytes:131089});
  assert!(committed.committed());
  assert_eq!(serde_json::to_value(committed).unwrap(),serde_json::json!({
   "status":"committed_raw","marker_id":"fixture-marker","wire_digest":"fixture-wire","wire_bytes":131089,
   "catalog_attached":false,"automatic_sync":false}));
  let uncertain=FreshRawExportReport::from_outcome(O::UncertainAfterAttempt);
  assert!(!uncertain.committed());
  assert_eq!(serde_json::to_value(uncertain).unwrap(),serde_json::json!({
   "status":"uncertain_after_attempt","catalog_attached":false,"automatic_sync":false}));
  let unprovided=Path::new("fixture-missing");
  let err=run_fresh_raw_export(unprovided,"fresh.bin",1,unprovided,unprovided,
   FreshRawExportPartProfile::Legacy64KiB,2097152,false).unwrap_err();
  assert_eq!(err.to_string(),"fresh raw export requires explicit execute, valid scope, generation and quota");
 }

 /// A desktop process can retain derived keys for its one authorized profile,
 /// avoiding re-running scrypt per file. Raw master input is dropped at open.
 pub struct ManagedSession{
  preview_worker:Option<Box<dyn resident_owner::ResidentPreviewHost>>,
  preview_gate:Option<(resident_owner::RevocationGate,crate::immutable_pack::ObservedPreviewAuthority)>,
  preview_session_id:String,state:PathBuf,profile:Profile,keys:Keys,authority:ProfileAuthority}
 impl ManagedSession{
  pub fn open(_state:&Path)->Result<Self>{anyhow::bail!("registered CloudSync family route required")}
  fn read_current_profile(&self)->Result<(PathBuf,Profile)>{
   existing_profile_registered(self.authority.family.as_deref().context("registered CloudSync family route required")?)
  }
  pub fn open_registered(lease:ManagedFamilyLease)->Result<Self>{Self::open_registered_arc(Arc::new(lease))}
  fn open_registered_arc(lease:Arc<ManagedFamilyLease>)->Result<Self>{let master=secret()?;Self::open_registered_master(lease,master)}
  // Old internal state-only callers remain fail closed until converted.
  fn open_owned_master(_state:&Path,_master:Zeroizing<String>)->Result<Self>{anyhow::bail!("registered CloudSync family route required")}
  fn open_registered_master(lease:Arc<ManagedFamilyLease>,master:Zeroizing<String>)->Result<Self>{
   ensure!(!master.is_empty()&&master.len()<=1024,"invalid shared master");
   lease.require_existing()?;
   let(state,p)=existing_profile_registered(&lease)?;
   lease.verify_profile_paths(&p.workspace,&state,&p.repository)?;
   let k=keys(&p.public,&master)?;drop(master);
   let a=profile_authority_impl(Some(lease.clone()),p.workspace.clone(),p.repository.clone(),&p.public,Some((state.clone(),p.state_id.clone())),false)?;
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&a)?;
   let g=object.catalog_latest(&k.catalog)?;ensure!(g>0,"repository has no authenticated genesis");object.read_catalog(g,&k.catalog)?;drop(object);
   Ok(Self{
    preview_worker:None,
    preview_gate:None,
    preview_session_id:random_id()?,state,profile:p,keys:k,authority:a})
  }

 // Active managed profile v1 has immutable global defaults and no activated
 // persisted per-path policy. Build an explicit trusted legacy genesis recipe
 // through the same resolver; future policy activation must supply a separately
 // durable verified floor, and may not take this legacy branch for old unknown rows.
 fn legacy_write_recipe(&self,path:&str,id:&str)->Result<cloudsync_base::processor_policy::ManagedWriteRecipe>{
  use cloudsync_base::processor_policy::{Policy,Effective,Compression as PCompression,ManagedWriteRecipe};
  let p=&self.profile.public;
  ensure!(self.authority.scope(&p.binding,id,path),"managed recipe authority");
  let compress=match p.compression{Compression::Raw=>PCompression::Off,Compression::Gzip=>PCompression::Gzip,Compression::Zstd=>PCompression::Zstd};
  let policy=Policy::new(p.binding.clone(),Effective{content_crypt:p.content_crypt,compress,..Effective::default()},vec![])?;
  let digest=ManagedWriteRecipe::policy_digest(&policy)?;
  Ok(ManagedWriteRecipe::freeze(&policy,&p.binding,path,true,self.keys.read_content().is_some(),p.parameters.key_version,0,&digest)?)
 }
 /// Read authenticated logical names only; never enumerate physical objects or hydrate.
 /// The returned generation is a read observation, not a write grant.
 pub fn selection_tree_json(&self,parent:&str,expected:Option<u64>,offset:usize,page_size:usize)->Result<serde_json::Value>{
   let(state,profile)=self.read_current_profile()?;
   ensure!(state==self.state&&profile==self.profile,"managed profile changed; reopen session");
   let(p,k,a)=(&self.profile,&self.keys,&self.authority);
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a)?;
   let g=object.catalog_latest(&k.catalog)?;
   let current=object.read_catalog(g,&k.catalog)?;
   let page=managed_selection_tree::project(g,parent,expected,offset,page_size,&current.files(),&current.directories(),p.public.compression,p.public.content_crypt)?;
   let(final_state,final_profile)=self.read_current_profile()?;
   ensure!(final_state==self.state&&final_profile==self.profile,"managed profile changed; reopen session");
   a.work_ok()?;
   ensure!(object.catalog_latest(&k.catalog)?==g,"managed selection catalog changed");
   Ok(serde_json::to_value(page)?)
 }
 /// Read names and kinds from the ordinary local workspace and authenticated
 /// remote catalog. This separate observation does not hydrate or apply scope.
 pub fn workspace_selection_tree_json(&self,parent:&str,expected:Option<&ManagedWorkspaceContext>,offset:usize,page_size:usize)->Result<serde_json::Value>{
    Ok(serde_json::to_value(self.workspace_selection_tree_page(parent,expected,offset,page_size)?)?)
 }
 /// Additive proof envelope with canonical Rust path keys for native display.
 pub fn workspace_selection_tree_proof_json(&self,parent:&str,expected:Option<&ManagedWorkspaceContext>,offset:usize,page_size:usize)->Result<serde_json::Value>{
    managed_workspace_tree::page_proof(self.workspace_selection_tree_page(parent,expected,offset,page_size)?,offset)
 }
 fn workspace_selection_tree_page(&self,parent:&str,expected:Option<&ManagedWorkspaceContext>,offset:usize,page_size:usize)->Result<managed_workspace_tree::Page>{
    let(state,profile)=self.read_current_profile()?;
    ensure!(state==self.state&&profile==self.profile,"managed profile changed; reopen session");
    let(p,k,a)=(&self.profile,&self.keys,&self.authority);
    let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a)?;
    let g=object.catalog_latest(&k.catalog)?;
    let current=object.read_catalog(g,&k.catalog)?;
    let local=managed_sync::scan_workspace(a)?;
    let context=managed_workspace_tree::context(self.selection_context_for(g)?,&local)?;
    let page=managed_workspace_tree::project(context,expected,parent,offset,page_size,&local,&current.files(),&current.directories())?;
    // A second bounded metadata scan detects changed name/kind inventories.
    // This is an observation; no atomic snapshot of filesystem activity is claimed.
    ensure!(managed_sync::scan_workspace(a)?==local,"managed workspace inventory changed");
    let(final_state,final_profile)=self.read_current_profile()?;
    ensure!(final_state==self.state&&final_profile==self.profile,"managed profile changed; reopen session");
    a.work_ok()?;
    ensure!(object.catalog_latest(&k.catalog)?==g,"managed workspace catalog changed");
    Ok(page)
 }
 /// Pure dry-run of recursive choices against an exact workspace/catalog
 /// observation. Local-only choices remain inactive; no persisted policy is changed.
 pub fn preview_workspace_selection(&self,draft:ManagedWorkspaceSelectionDraft)->Result<ManagedWorkspaceSelectionPreview>{
    let(state,profile)=self.read_current_profile()?;
    ensure!(state==self.state&&profile==self.profile,"managed profile changed; reopen session");
    let(p,k,a)=(&self.profile,&self.keys,&self.authority);
    let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a)?;
    let g=object.catalog_latest(&k.catalog)?;
    let current=object.read_catalog(g,&k.catalog)?;
    let local=managed_sync::scan_workspace(a)?;
    let context=managed_workspace_tree::context(self.selection_context_for(g)?,&local)?;
    let preview=managed_workspace_tree::preview(context,draft,&local,&current.files(),&current.directories())?;
    ensure!(managed_sync::scan_workspace(a)?==local,"managed workspace inventory changed");
    let(final_state,final_profile)=self.read_current_profile()?;
    ensure!(final_state==self.state&&final_profile==self.profile,"managed profile changed; reopen session");
    a.work_ok()?;
    ensure!(object.catalog_latest(&k.catalog)?==g,"managed workspace catalog changed");
    Ok(preview)
 }
 /// Additive read-only envelope binds the exact bounded draft bytes supplied by
 /// the CLI to the canonical selection from the existing authenticated preview.
 pub fn preview_workspace_selection_proof(&self,submitted:&[u8])->Result<serde_json::Value>{
    ensure!(submitted.len()<=1024*1024,"managed workspace draft input exceeds limit");
    let draft:ManagedWorkspaceSelectionDraft=serde_json::from_slice(submitted).map_err(|_|anyhow::anyhow!("invalid managed workspace draft JSON"))?;
    managed_workspace_tree::preview_proof(self.preview_workspace_selection(draft)?,submitted)
 }
 fn selection_context_for(&self,generation:u64)->Result<ManagedSelectionContext>{
   ensure!(generation>0,"managed selection catalog missing");
   let p=&self.profile;
   // Scope is local-profile-specific even for two attachments to one repo;
   // no raw physical FileID/path is returned to the caller.
   let bytes=serde_json::to_vec(&("CloudSync/managed-selection-preview-v1",&p.public.repo_id,&p.workspace_id,&p.state_id,&p.repository_id))?;
   Ok(ManagedSelectionContext{schema:1,profile_scope:blake3::hash(&bytes).to_hex().to_string(),generation})
 }
 /// Observe the exact authenticated catalog generation and local profile scope.
 /// This comparison context is not a grant or durable selection setting.
 pub fn selection_preview_context(&self)->Result<ManagedSelectionContext>{
   let(state,profile)=self.read_current_profile()?;
   ensure!(state==self.state&&profile==self.profile,"managed profile changed; reopen session");
   let(p,k,a)=(&self.profile,&self.keys,&self.authority);
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a)?;
   let g=object.catalog_latest(&k.catalog)?;object.read_catalog(g,&k.catalog)?;
   let result=self.selection_context_for(g)?;
   let(final_state,final_profile)=self.read_current_profile()?;
   ensure!(final_state==self.state&&final_profile==self.profile,"managed profile changed; reopen session");
   a.work_ok()?;ensure!(object.catalog_latest(&k.catalog)?==g,"managed selection catalog changed");
   Ok(result)
 }
 /// Dry-run recursive choices against the current authenticated catalog.
 /// No persistence, engine integration, removal, transfer, or auto-rebase.
 pub fn preview_selection(&self,draft:ManagedSelectionDraft)->Result<ManagedSelectionPreview>{
   let(state,profile)=self.read_current_profile()?;
   ensure!(state==self.state&&profile==self.profile,"managed profile changed; reopen session");
   let(p,k,a)=(&self.profile,&self.keys,&self.authority);
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a)?;
   let g=object.catalog_latest(&k.catalog)?;
   let context=self.selection_context_for(g)?;
   ensure!(draft.context==context,"managed selection draft profile or generation changed");
   let current=object.read_catalog(g,&k.catalog)?;
   let result=managed_selection_preview::preview(context,draft,&current.files(),&current.directories())?;
   let(final_state,final_profile)=self.read_current_profile()?;
   ensure!(final_state==self.state&&final_profile==self.profile,"managed profile changed; reopen session");
   a.work_ok()?;ensure!(object.catalog_latest(&k.catalog)?==g,"managed selection catalog changed");
   Ok(result)
 }
 /// Read local saved draft and current authenticated review context only.
 pub fn stored_selection_draft(&self)->Result<ManagedSelectionDraftStatus>{
   let before=self.selection_preview_context()?;
   let store=managed_selection_draft_store::DraftStore::open(&self.state,&self.profile.state_id,&before.profile_scope)?;
   let draft=store.latest()?;
   let current=self.selection_preview_context()?;
   ensure!(before.profile_scope==current.profile_scope,"managed selection draft profile changed");
   ManagedSelectionDraftStatus::new(draft,current)
 }
 /// Save a reviewed *draft* in private local state using local revision CAS.
 /// This cannot activate selection, change sync, or alter any baseline/journal.
 /// If the remote catalog advances after publication, report re-review required.
 pub fn save_selection_draft(&self,expected_revision:u64,draft:ManagedSelectionDraft)->Result<ManagedSelectionDraftStatus>{
   let preview=self.preview_selection(draft)?;
   let store=managed_selection_draft_store::DraftStore::open(&self.state,&self.profile.state_id,&preview.context.profile_scope)?;
   let current=self.selection_preview_context()?;
   ensure!(current==preview.context,"managed selection draft profile or generation changed");
   let record=store.append(expected_revision,&current,preview,||{ensure!(self.selection_preview_context()?==current,"managed selection draft profile or generation changed");Ok(())})?;
   let after=self.selection_preview_context()?;
   ManagedSelectionDraftStatus::new(Some(record),after)
 }
 pub fn execute(&self,other:Action)->Result<serde_json::Value>{
   let get=matches!(&other,Action::Get{..});let scope_error=|e:anyhow::Error|if get{e.context(CurrentReadFailure::ScopeChanged)}else{e};
   let(state,current_profile)=self.read_current_profile().map_err(&scope_error)?;if state!=self.state||current_profile!=self.profile{return Err(scope_error(anyhow::anyhow!("managed profile changed; reopen session")))}
   let(p,k,a)=(&self.profile,&self.keys,&self.authority);let state=&self.state;
   if matches!(&other,Action::Put{..}|Action::MakeDirectory{..}|Action::Rename{..}|Action::Delete{..}){self.ensure_processor_pair_ready()?;}
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a).map_err(&scope_error)?;
   let g=object.catalog_latest(&k.catalog).map_err(&scope_error)?;if g==0{return Err(scope_error(anyhow::anyhow!("repository has no authenticated genesis")))}let current=object.read_catalog(g,&k.catalog).map_err(&scope_error)?;
   match other{
     Action::SyncOnceWithPreviews=>self.sync_with_previews(),
     Action::SyncOnce=>Ok(serde_json::to_value(self.sync_once()?)?),
     Action::List=>Ok(serde_json::json!({"profile":profile_info(&p,g),"files":current.files(),"directories":current.directories()})),
     Action::Put{path,expected}=>{
      ensure!(valid_path(&path)&&expected>0,"invalid managed put path/generation");let source=workspace_target(&a,&path,false)?;security::ordinary(&source,false)?;
      let old=object.read_catalog(expected,&k.catalog)?;let id=old.file_by_path(&path).map(|x|x.id).map_or_else(random_id,Ok)?;
      let canonical=old.path(&id).unwrap_or(&path);
      let (recipe,active_rev)=self.active_write_recipe(canonical,&id)?;let content_key=k.content_for_write_recipe(&p.public,&recipe,active_rev)?;
      let source=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
      let mut reader=source.open_reader()?;let identity=cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut std::io::sink(),DATA_LIMIT)?;drop(reader);source.verify_unchanged()?;
      let bytes=ExpectedLogical{len:identity.size,blake3:*blake3::Hash::from_hex(&identity.digest)?.as_bytes()};let stage=stage_dir(&state)?;
      let proposal=random_id()?;let wire_dir=if recipe.requested==cloudsync_base::logical_object::StreamMode::Raw&&!recipe.content_crypt{stage.path().to_owned()}else{object.catalog_wire_stage_dir(&id,canonical,&proposal,limits().max_stored)?};
      let prep=streaming_object::prepare_stream_from_stable_source(p.public.binding.clone(),canonical,source,bytes,recipe.requested,recipe.naming,recipe.content_crypt,content_key,recipe.key_version,recipe.policy_revision,limits(),&wire_dir,recipe.compression_level)?;
      let result=object.put_catalog(expected,&id,canonical,&proposal,&prep,content_key,&k.manifest,&k.catalog,limits(),stage.path())?;
      if matches!(result,PutOutcome::Committed{..}){self.refresh_active_processor_pointer()?;}
      Ok(match result{PutOutcome::Committed{catalog_generation,proposal_id}=>serde_json::json!({"status":"committed","id":id,"proposal":proposal_id,"generation":catalog_generation}),PutOutcome::ConflictRetained{proposal_id,current_generation}=>serde_json::json!({"status":"conflict_retained","id":id,"proposal":proposal_id,"generation":current_generation})})
     },
     Action::Get{path}=>{
      ensure!(valid_path(&path)&&!reserved_index(&path),"invalid or reserved managed get path");let f=current.file_by_path(&path).context("file not found").context(CurrentReadFailure::ScopeChanged)?;
      let check=||{if object.catalog_latest(&k.catalog).context(CurrentReadFailure::ScopeChanged)?!=g{return Err(anyhow::anyhow!("materialization catalog generation changed").context(CurrentReadFailure::ScopeChanged))}Ok(())};
      let v=materialize_from(a,&f.path,false,&check,None,|out|object.read_current_expected_into(&f.id,&f.path,k.read_content(),&k.manifest,&k.catalog,limits(),f.size,&f.digest,out))?;let size=v.len;
       Ok(serde_json::json!({"status":"materialized","id":f.id,"path":f.path,"size":size,"generation":g}))
     },
     Action::History{generation,id,output}=>{
      ensure!(opaque(&id)&&valid_path(&output)&&!reserved_index(&output)&&generation>0,"invalid or reserved history request");let v=materialize_from(a,&output,false,&||a.work_ok(),None,|out|object.read_history_into(generation,&id,k.read_content(),&k.manifest,&k.catalog,limits(),out))?;let size=v.len;
       Ok(serde_json::json!({"status":"history_materialized","id":id,"path":output,"size":size,"generation":generation}))
     },
     Action::Proposal{id,output}=>{
      ensure!(opaque(&id)&&valid_path(&output)&&!reserved_index(&output),"invalid or reserved proposal request");let v=materialize_from(a,&output,false,&||a.work_ok(),None,|out|object.read_proposal_into(&id,k.read_content(),&k.manifest,&k.catalog,limits(),out))?;let size=v.len;
       Ok(serde_json::json!({"status":"proposal_materialized","proposal":id,"path":output,"size":size}))
     },
     Action::MakeDirectory{path,expected}=>{
      ensure!(valid_path(&path)&&!reserved_index(&path)&&expected>0,"invalid or reserved directory request");let id=random_id()?;let next=object.create_directory(expected,&id,&path,&k.catalog)?;
      self.refresh_active_processor_pointer()?;
      Ok(serde_json::json!({"status":"repository_directory_created","id":id,"path":path,"generation":next.generation(),"current_generation":object.catalog_latest(&k.catalog)?}))
     },
     Action::Rename{from,to,expected}=>{
      ensure!(expected>0&&!reserved_index(&to),"invalid rename generation or reserved destination");let next=object.rename_catalog(expected,&from,&to,&k.catalog)?;
      self.refresh_active_processor_pointer()?;
      Ok(serde_json::json!({"status":"repository_renamed","generation":next.generation(),"current_generation":object.catalog_latest(&k.catalog)?}))
     },
     Action::Delete{path,expected}=>{
      ensure!(expected>0,"invalid delete generation");let next=object.delete_catalog(expected,&path,&k.catalog)?;
      self.refresh_active_processor_pointer()?;
      Ok(serde_json::json!({"status":"repository_tombstoned","generation":next.generation(),"current_generation":object.catalog_latest(&k.catalog)?}))
     },
     _=>anyhow::bail!("unsupported managed session action"),
   }
  }
 }
 fn reserved_index(path:&str)->bool{cloudsync_base::local_apply_contract::reserved(path)||path.split('/').any(|p|p.eq_ignore_ascii_case(".cloudsync-work"))||path.split('/').next().is_some_and(|p|p.eq_ignore_ascii_case(".cloudsync-managed-state"))||path.split('/').any(|p|{let p=p.to_ascii_lowercase();[".cloudsync-managed-stage-",".cloudsync-managed-quarantine-"].into_iter().any(|prefix|p.strip_prefix(prefix).and_then(|s|s.strip_suffix(".tmp")).is_some_and(opaque))})}
 fn safe_workspace_canonical(a:&ProfileAuthority,p:&Path)->Result<()>{let canonical=p.canonicalize()?;let relative=canonical.strip_prefix(&a.workspace).context("workspace path escaped")?;ensure!(relative.components().next().is_some(),"empty workspace relative path");for (i,c) in relative.components().enumerate(){let name=c.as_os_str().to_str().context("unsupported local path")?;let folded=name.to_ascii_lowercase();ensure!(!cloudsync_base::local_apply_contract::reserved(name)&&(i!=0||!folded.eq_ignore_ascii_case(".cloudsync-managed-state"))&&![".cloudsync-managed-stage-",".cloudsync-managed-quarantine-"].into_iter().any(|prefix|folded.strip_prefix(prefix).and_then(|s|s.strip_suffix(".tmp")).is_some_and(opaque)),"reserved workspace location");}Ok(())}
 fn workspace_target(a:&ProfileAuthority,path:&str,create_parent:bool)->Result<PathBuf>{
  a.work_ok()?;ensure!(valid_path(path)&&!reserved_index(path),"invalid or reserved local path");let parts:Vec<_>=path.split('/').collect();let mut target=a.workspace.clone();
  for part in &parts[..parts.len()-1]{target.push(part);match fs::symlink_metadata(&target){Ok(_)=>{security::ordinary(&target,true)?;},Err(e)if e.kind()==std::io::ErrorKind::NotFound&&create_parent=>{fs::create_dir(&target)?;security::ordinary(&target,true)?;},Err(e)=>return Err(e.into())}
   safe_workspace_canonical(a,&target)?;}
  target.push(parts.last().context("missing local file")?);match fs::symlink_metadata(&target){Ok(_)=>safe_workspace_canonical(a,&target)?,Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())};a.work_ok()?;Ok(target)
 }
 fn digest_file(path:&Path,max:u64)->Result<ExpectedLogical>{
  let m=security::ordinary(path,false)?;ensure!(m.len()<=max,"local object exceeds limit");let before=security::identity(path,false)?;let mut f=security::open_regular_read(path)?;
  let mut n=0u64;let mut h=blake3::Hasher::new();let mut buf=[0u8;65536];loop{let k=f.read(&mut buf)?;if k==0{break}n=n.checked_add(k as u64).context("local size overflow")?;ensure!(n<=max,"local object exceeds limit");h.update(&buf[..k]);}
  ensure!(n==m.len()&&security::identity(path,false)?==before,"local source changed");Ok(ExpectedLogical{len:n,blake3:*h.finalize().as_bytes()})
 }
 // Decode directly into the only private final candidate. Owner or identity
 // mismatch is a deferred/rejected publication, not permission to duplicate
 // the decoded data. The consuming publication releases the decoder handle
 // and reacquires the exact same physical object before its no-clobber move.
 struct ManagedDecodedSource { path:PathBuf, file:fs::File,id:String,expected:ExpectedLogical,exclusive:bool }
 impl ManagedDecodedSource{
  fn path(&self)->&Path{&self.path}
  fn check_binding(&self)->Result<()>{
   security::private_file_locked(&self.file)?;
   ensure!(security::locked_id(&self.file)?==self.id,"managed decoded source identity changed");
   if self.exclusive{security::managed_decoded_copy_binding(&self.file,&self.path)?;}else{ensure!(security::identity(&self.path,false)?==self.id,"managed decoded path changed");}Ok(())
  }
  fn check(&mut self)->Result<()>{
   use std::io::{Seek,SeekFrom};self.check_binding()?;
   self.file.seek(SeekFrom::Start(0))?;let actual=digest_decoded_handle(&mut self.file,self.expected.len)?;
   ensure!(actual.len==self.expected.len&&actual.blake3==self.expected.blake3,"managed decoded source integrity mismatch");self.file.seek(SeekFrom::Start(0))?;self.check_binding()?;Ok(())
  }
 }
 fn digest_decoded_handle(f:&mut fs::File,max:u64)->Result<ExpectedLogical>{
  let mut n=0u64;let mut h=blake3::Hasher::new();let mut bytes=[0u8;65536];
  loop{let k=f.read(&mut bytes)?;if k==0{break}n=n.checked_add(k as u64).context("managed decoded size overflow")?;ensure!(n<=max,"managed decoded size bound");h.update(&bytes[..k]);}
  Ok(ExpectedLogical{len:n,blake3:*h.finalize().as_bytes()})
 }
 fn managed_decoded_source(stage:&ManagedStage,v:&VerifiedObject)->Result<ManagedDecodedSource>{
  let expected=ExpectedLogical{len:v.len(),blake3:v.digest()};qualify_managed_decoded(stage,v.path(),expected,false)
 }
 fn qualify_managed_decoded(stage:&ManagedStage,source:&Path,expected:ExpectedLogical,for_publication:bool)->Result<ManagedDecodedSource>{
  ensure!(source.parent()==Some(stage.path())&&source.file_name().is_some(),"decoded source outside managed operation");
  security::private_dir(stage.path())?;
   let input=if for_publication{security::open_managed_decoded_for_publication(source)?}else{security::open_regular_read(source)?};let id=security::locked_id(&input)?;
   ensure!(security::managed_decoded_input_owner(&input,source)?,"decoded source owner mismatch; no copy fallback");
   let mut result=ManagedDecodedSource{path:source.to_owned(),file:input,id,expected,exclusive:for_publication};result.check()?;Ok(result)
 }
 #[cfg(test)]
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]enum FixtureMaterializeFault{BeforeRead,DuringWrite,AfterVerifiedStage}
 #[cfg(test)]
 thread_local!{static FIXTURE_MATERIALIZE_FAULT:std::cell::RefCell<Option<(String,FixtureMaterializeFault)>>=const{std::cell::RefCell::new(None)};}
 #[cfg(test)]
 fn fixture_materialize_fault(path:&str,phase:FixtureMaterializeFault)->bool{
  FIXTURE_MATERIALIZE_FAULT.with(|slot|{let mut item=slot.borrow_mut();if item.as_ref().is_some_and(|(p,kind)|p==path&&*kind==phase){item.take();true}else{false}})
 }
 #[cfg(test)]
 struct FixtureLocalWriteFailure<'a>{inner:&'a mut fs::File,left:usize}
 #[cfg(test)]
 impl Write for FixtureLocalWriteFailure<'_>{
  fn write(&mut self,b:&[u8])->std::io::Result<usize>{if self.left==0&&!b.is_empty(){return Err(std::io::Error::other("fixture local destination write failure"))}let n=self.inner.write(&b[..b.len().min(self.left)])?;self.left-=n;Ok(n)}
  fn flush(&mut self)->std::io::Result<()>{self.inner.flush()}
 }
 /// Sole complete new generation: private same-parent candidate. Existing
 /// matching destination is observation-only; unknown dispatch retains proof.
 fn materialize_from(a:&ProfileAuthority,path:&str,selected:bool,fence:&dyn Fn()->Result<()>,published_id:Option<&mut Option<String>>,read:impl FnOnce(&mut dyn Write)->Result<ExpectedLogical>)->Result<ExpectedLogical>{
  ensure!(selected==published_id.is_some(),"selected materialization receipt mismatch");fence()?;
  #[cfg(test)] if fixture_materialize_fault(path,FixtureMaterializeFault::BeforeRead){anyhow::bail!("fixture local materialization failed before source read")}
  ensure!(a.root(&a.binding,&a.repo_id,&a.repo),"managed repository authority changed");let target=workspace_target(a,path,!selected)?;
  let parent=target.parent().context("fresh materialization parent")?;let parent_id=security::identity(parent,true)?;
  let parents=security::ReplacementAckParentLease::open(&a.workspace,&a.workspace_id,&target,&parent_id)?;
  let parent_handle=security::wps_replace_directory_lease(parent)?;let parent_acl=security::wps_replace_directory_acl(&parent_handle)?;
  let stage_path=parent.join(format!(".cloudsync-managed-stage-{}.tmp",blake3::hash(path.to_lowercase().as_bytes()).to_hex()));
  ensure!(fs::symlink_metadata(&stage_path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unresolved fresh materialization stage; retain without replay");
  match fs::symlink_metadata(&target){
   Ok(_)=>{ensure!(!selected,"selected fresh materialization target already exists");let expected=read(&mut std::io::sink())?;fence()?;
     ensure!(workspace_target(a,path,false)?==target,"local materialization target changed");let got=digest_file(&target,expected.len).context("local destination conflict; no overwrite")?;ensure!(got.len==expected.len&&got.blake3==expected.blake3,"local destination conflict; no overwrite");fence()?;return Ok(expected)},
   Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())
  }
  struct FreshStage{file:fs::File,path:PathBuf,full:String,cleanup:bool}
  impl Drop for FreshStage{fn drop(&mut self){if self.cleanup&&security::full_file_identity_handle(&self.file).is_ok_and(|x|x==self.full)&&security::private_file_locked(&self.file).is_ok()&&security::locked_path_matches(&self.file,&self.path).is_ok(){let _=security::delete_locked(&self.file);}}}
  let file=security::create_managed_fresh_private_locked(&stage_path)?;let full=security::full_file_identity_handle(&file)?;
  let mut stage=FreshStage{file,path:stage_path,full,cleanup:true};let legacy=security::locked_id(&stage.file)?;let acl=security::acl_fingerprint_handle(&stage.file)?;
  parents.verify_leaf(&stage.path,&stage.file)?;fence()?;
  #[cfg(test)] let expected=if fixture_materialize_fault(path,FixtureMaterializeFault::DuringWrite){let mut writer=FixtureLocalWriteFailure{inner:&mut stage.file,left:64*1024};read(&mut writer)?}else{read(&mut stage.file)?};
  #[cfg(not(test))] let expected=read(&mut stage.file)?;
  stage.file.sync_all()?;
  use std::io::{Seek,SeekFrom};stage.file.seek(SeekFrom::Start(0))?;let actual=digest_decoded_handle(&mut stage.file,expected.len)?;ensure!(actual.len==expected.len&&actual.blake3==expected.blake3,"fresh materialization witness changed");
  #[cfg(test)] if fixture_materialize_fault(path,FixtureMaterializeFault::AfterVerifiedStage){anyhow::bail!("fixture local materialization failed after independent stage verification")}
  a.work_ok()?;ensure!(a.root(&a.binding,&a.repo_id,&a.repo)&&workspace_target(a,path,false)?==target,"fresh materialization authority changed");
  fence()?;parents.verify_leaf(&stage.path,&stage.file)?;ensure!(security::full_file_identity_handle(&stage.file)?==stage.full&&fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fresh materialization destination changed");
  stage.cleanup=false;// No pathname cleanup after unknown publication dispatch.
  security::rename_into_verified_directory(&stage.file,&parent_handle,target.file_name().context("fresh materialization leaf")?,&legacy,&acl,&parent_id,Some(&parent_acl))?;
  parents.verify_leaf(&target,&stage.file)?;ensure!(security::full_file_identity_handle(&stage.file)?==stage.full&&security::acl_fingerprint_handle(&stage.file)?==acl,"fresh materialization final identity changed");
  if let Some(receipt)=published_id{ensure!(receipt.is_none(),"fresh materialization duplicate receipt");*receipt=Some(legacy);}
  // Failure after publication retains the exact published generation, never rolls it back or replays bytes.
  if !selected{fence()?;a.work_ok()?;ensure!(a.root(&a.binding,&a.repo_id,&a.repo),"fresh materialization authority changed after publication; inspect retained file");}
  Ok(expected)
 }
  fn materialize(a:&ProfileAuthority,path:&str,v:VerifiedObject,stage:&ManagedStage)->Result<()>{
  materialize_inner(a,path,v,stage,None,None)
 }
  fn materialize_inner(a:&ProfileAuthority,path:&str,v:VerifiedObject,stage:&ManagedStage,fence:Option<&dyn Fn()->Result<()>>,published_id:Option<&mut Option<String>>)->Result<()>{
  ensure!(fence.is_some()==published_id.is_some(),"selected fresh materialization witness mismatch");
  if let Some(check)=fence{check()?;}
  let create_parent=fence.is_none();
  ensure!(a.root(&a.binding,&a.repo_id,&a.repo),"managed repository authority changed");let target=workspace_target(a,path,create_parent)?;let expected=ExpectedLogical{len:v.len(),blake3:v.digest()};
  match fs::symlink_metadata(&target){
   Ok(_)=>{
    if fence.is_some(){anyhow::bail!("selected fresh materialization target already exists")}
    let source=digest_file(v.path(),expected.len)?;ensure!(source.len==expected.len&&source.blake3==expected.blake3,"private source integrity");let got=digest_file(&target,expected.len).context("local destination conflict; no overwrite")?;ensure!(got.len==expected.len&&got.blake3==expected.blake3,"local destination conflict; no overwrite");return Ok(())},
   Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())
  }
   // Retain the verified decoder's exact physical ID while transferring its
   // temporary name, not its bytes. Reopen only that owned private candidate;
   // verify full content and ACL before the final no-replace handle rename.
  let parent=target.parent().context("materialization parent")?;
  let parent_id=security::identity(parent,true)?;
   let original_id=security::identity(v.path(),false)?;
   let mut owned=v.into_temp_path();
   let mut qualified=qualify_managed_decoded(stage,owned.as_ref(),expected,true)?;
   ensure!(qualified.id==original_id,"decoded candidate replaced before publication");
  let parents=security::ReplacementAckParentLease::open(&a.workspace,&a.workspace_id,&target,&parent_id)?;
  a.work_ok()?;ensure!(a.root(&a.binding,&a.repo_id,&a.repo),"managed repository authority changed");
  ensure!(workspace_target(a,path,false)?==target,"materialization path changed");
  qualified.check_binding()?;
  if let Some(check)=fence{check()?;ensure!(fs::symlink_metadata(&target).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"selected fresh materialization destination changed");qualified.check_binding()?;}
   // The rename may move the old name even if its postcondition cannot be
   // confirmed. The private operation owns cleanup; a TempPath must not
   // delete a different object that later appears at the vacated name.
   owned.disable_cleanup(true);
   security::rename_locked(&qualified.file,&target)?;
  parents.verify_leaf(&target,&qualified.file)?;qualified.path=target;qualified.check_binding()?;
  // Record the exact still-held published leaf identity, not a reopened
  // pathname. The selected fixture must match this before baseline commit.
  if let Some(receipt)=published_id{let id=security::locked_id(&qualified.file)?;ensure!(id==qualified.id&&receipt.is_none(),"selected fresh materialization held identity changed");*receipt=Some(id);}
  Ok(())
 }
#[path="managed_resident_owner.rs"] pub mod resident_owner;
#[path="managed_preview_sync.rs"] mod managed_preview_sync;
#[cfg(feature="resident-preview-worker")]
pub use managed_preview_sync::ManagedNativePreviewActivation;
#[path="managed_local_sync.rs"] mod managed_sync;
pub use managed_sync::SyncReport;
#[path="managed_processor_policy_control.rs"] pub mod processor_policy_control;
#[cfg(test)] #[path="managed_local_sync_tests.rs"] mod managed_sync_tests;
 #[cfg(test)]
 #[test]
 fn managed_direct_materialization_uses_one_private_final_stage_and_never_overwrites()->Result<()>{
  let fixture=tempfile::tempdir()?;let base=fixture.path().canonicalize()?;let workspace=base.join("workspace");security::fixture_inherited_workspace(&workspace)?;let repo=base.join("repo");security::create_private(&repo)?;
  let id="a".repeat(64);let a=ProfileAuthority{family:None,workspace:workspace.clone(),workspace_id:security::identity(&workspace,true)?,repo,repo_id:id.clone(),binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,state:None,allow_init:false};
  let path="data.bin";let target=workspace.join(path);let stage=workspace.join(format!(".cloudsync-managed-stage-{}.tmp",blake3::hash(path.as_bytes()).to_hex()));let bytes=b"synthetic single final stage";let wanted=||ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()};
  let mut receipt=None;let got=materialize_from(&a,path,true,&||Ok(()),Some(&mut receipt),|out|{ensure!(stage.exists()&&!target.exists(),"fresh stage not sole candidate");out.write_all(bytes)?;Ok(wanted())})?;assert_eq!(got.blake3,wanted().blake3);assert_eq!(security::identity(&target,false)?,receipt.context("held id missing")?);assert_eq!(fs::read(&target)?,bytes);assert!(!stage.exists());security::private_file(&target)?;
  let before=security::identity(&target,false)?;materialize_from(&a,path,false,&||Ok(()),None,|out|{ensure!(!stage.exists(),"matching destination needlessly staged");out.write_all(bytes)?;Ok(wanted())})?;assert_eq!(security::identity(&target,false)?,before);
  assert!(materialize_from(&a,path,false,&||Ok(()),None,|out|{out.write_all(b"foreign")?;Ok(ExpectedLogical{len:7,blake3:*blake3::hash(b"foreign").as_bytes()})}).is_err());assert_eq!(fs::read(&target)?,bytes);
  // An unresolved/foreign same-name stage must prevent even reading again.
  fs::write(&stage,b"unrelated candidate")?;let foreign=security::identity(&stage,false)?;
  assert!(materialize_from(&a,path,false,&||Ok(()),None,|_|anyhow::bail!("unexpected body read")).err().is_some_and(|e|e.to_string().contains("unresolved fresh materialization stage")));assert_eq!(security::identity(&stage,false)?,foreign);assert_eq!(fs::read(&stage)?,b"unrelated candidate");assert_eq!(fs::read(&target)?,bytes);Ok(())
 }
#[cfg(test)]
#[test]
fn generated_managed_stage_history_copy_uses_current_user_and_retains_archive()->Result<()>{
 let fixture=tempfile::tempdir()?;
 let state=fixture.path().canonicalize()?.join("state");security::create_private(&state)?;
 security::create_private(&state.join("stage"))?;
 let archive_dir=state.join("archive");security::create_private(&archive_dir)?;
 let occupied=archive_dir.join("occupied");fs::write(&occupied,b"unrelated existing bytes")?;
 let archive=archive_dir.join("retained");
 let stage=stage_dir(&state)?;let container=stage.path().parent().context("fixture stage outer")?.to_owned();
 security::private_dir(stage.path())?;
 let source=stage.path().join("history-copy");
 let mut file=security::create_managed_history_copy_child(&source)?;
 let id=security::locked_id(&file)?;
 file.write_all(b"synthetic prior history")?;file.sync_all()?;
 security::private_file_locked(&file)?;
 assert!(security::create_managed_history_copy_child(&source).is_err());
 assert!(security::rename_locked(&file,&occupied).is_err());
 assert_eq!(fs::read(&occupied)?,b"unrelated existing bytes");
 security::rename_locked(&file,&archive)?;
 assert_eq!(security::locked_id(&file)?,id);
 security::private_file_locked(&file)?;drop(file);
 drop(stage);
 assert!(fs::symlink_metadata(&container).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound));
 let held=security::private_archive_locked(&archive)?;assert_eq!(security::locked_id(&held)?,id);drop(held);
 assert_eq!(fs::read(&archive)?,b"synthetic prior history");
 assert_eq!(fs::read(&occupied)?,b"unrelated existing bytes");
 Ok(())
}
#[cfg(test)]
#[test]
fn generated_managed_decoded_source_retains_verified_owner_and_bytes()->Result<()>{
 let fixture=tempfile::tempdir()?;let state=fixture.path().canonicalize()?.join("state");
 security::create_private(&state)?;security::create_private(&state.join("stage"))?;
 let stage=stage_dir(&state)?;let bytes=b"synthetic decoded payload";
 let name=stage.path().join(format!("wire-{}.tmp",uuid::Uuid::new_v4().simple()));let file=security::create_owned_staging_file(&name)?;
 let mut raw=tempfile::NamedTempFile::from_parts(file,tempfile::TempPath::try_from_path(name)?);raw.write_all(bytes)?;raw.as_file().sync_all()?;
 let original_id=security::identity(raw.path(),false)?;let owner_matches=security::private_file(raw.path()).is_ok();
 let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()};
 let source=qualify_managed_decoded(&stage,raw.path(),expected,false)?;
 source.check_binding()?;assert_eq!(source.path()==raw.path(),owner_matches);
 assert_eq!(security::identity(raw.path(),false)?,original_id);
 assert_eq!(security::private_file(raw.path()).is_ok(),owner_matches);
 assert_eq!(fs::read(raw.path())?,bytes);
 drop(source);drop(raw);drop(stage);
 let stage=stage_dir(&state)?;let name=stage.path().join(format!("wire-{}.tmp",uuid::Uuid::new_v4().simple()));let file=security::create_owned_staging_file(&name)?;
 let mut raw=tempfile::NamedTempFile::from_parts(file,tempfile::TempPath::try_from_path(name)?);
 raw.write_all(bytes)?;raw.as_file().sync_all()?;
 let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()};
 let raw_id=security::identity(raw.path(),false)?;
 let raw=raw.into_temp_path();let mut publication=qualify_managed_decoded(&stage,raw.as_ref(),expected,true)?;
 assert_eq!(publication.id,raw_id);assert!(publication.exclusive);assert!(!stage.path().join("verified-decoded-copy").exists());
 let target=state.join("materialized");let occupied=state.join("occupied");fs::write(&occupied,b"not replaced")?;
 assert!(security::rename_locked(&publication.file,&occupied).is_err());
 publication.check_binding()?;
 security::rename_locked(&publication.file,&target)?;publication.path=target.clone();publication.check_binding()?;
 let materialized_id=publication.id.clone();drop(publication);drop(raw);drop(stage);security::private_file(&target)?;
 assert_eq!(security::identity(&target,false)?,materialized_id);assert_eq!(fs::read(&occupied)?,b"not replaced");
 assert_eq!(fs::read(&target)?,bytes);
 let stage=stage_dir(&state)?;let foreign=stage.path().join(".tmp-foreign-decoder-fixture");
 let mut f=security::fixture_managed_decoded_foreign_acl(&foreign)?;f.write_all(bytes)?;f.sync_all()?;
 let foreign_id=security::identity(&foreign,false)?;
 let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()};
 assert!(qualify_managed_decoded(&stage,&foreign,expected,false).is_err());
 let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()};
 assert!(qualify_managed_decoded(&stage,&foreign,expected,true).is_err());
 assert_eq!(security::identity(&foreign,false)?,foreign_id);assert_eq!(fs::read(&foreign)?,bytes);
 assert!(!stage.path().join("verified-decoded-copy").exists());drop(f);drop(stage);
 let stage=stage_dir(&state)?;let copy=stage.path().join("verified-decoded-copy");
 let mut f=security::create_managed_decoded_copy_child(&copy,false)?;
 f.write_all(b"no overwrite")?;f.sync_all()?;assert!(security::create_managed_decoded_copy_child(&copy,false).is_err());
 assert!(security::create_managed_decoded_copy_child(&stage.path().join("foreign"),false).is_err());
 assert_eq!(fs::read(&copy)?,b"no overwrite");
 drop(f);drop(stage);Ok(())
}
#[cfg(test)]
#[test]
fn managed_materialization_holds_all_target_ancestors_and_rejects_changed_generation()->Result<()>{
 let fixture=tempfile::tempdir()?;let base=fixture.path().canonicalize()?;
 let state=base.join("state");security::create_private(&state)?;security::create_private(&state.join("stage"))?;
 let workspace=base.join("workspace");fs::create_dir(&workspace)?;let root_id=security::identity(&workspace,true)?;
 let outer=workspace.join("outer");let parent=outer.join("inner");fs::create_dir_all(&parent)?;
 let target=parent.join("materialized");let parent_id=security::identity(&parent,true)?;
 let stage=stage_dir(&state)?;let bytes=b"synthetic nested publication";
 let name=stage.path().join(format!("wire-{}.tmp",uuid::Uuid::new_v4().simple()));let file=security::create_owned_staging_file(&name)?;
 let mut raw=tempfile::NamedTempFile::from_parts(file,tempfile::TempPath::try_from_path(name)?);raw.write_all(bytes)?;raw.as_file().sync_all()?;
 let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(bytes).as_bytes()};
 let raw=raw.into_temp_path();let mut publication=qualify_managed_decoded(&stage,raw.as_ref(),expected,true)?;
 let old=workspace.join("old-outer");fs::rename(&outer,&old)?;fs::create_dir_all(&parent)?;
 let next_parent_id=security::identity(&parent,true)?;assert_ne!(parent_id,next_parent_id);
 assert!(security::ReplacementAckParentLease::open(&workspace,&root_id,&target,&parent_id).is_err());
 publication.check_binding()?;assert!(!target.exists());
 let ancestors=security::ReplacementAckParentLease::open(&workspace,&root_id,&target,&next_parent_id)?;
 assert!(fs::rename(&outer,workspace.join("moved-outer")).is_err());
 assert!(fs::rename(&parent,outer.join("moved-inner")).is_err());
 security::rename_locked(&publication.file,&target)?;ancestors.verify_leaf(&target,&publication.file)?;
 publication.path=target.clone();publication.check_binding()?;let file_id=publication.id.clone();
 drop(publication);drop(ancestors);drop(raw);drop(stage);
 assert_eq!(security::identity(&target,false)?,file_id);assert_eq!(fs::read(&target)?,bytes);
 assert!(old.join("inner").is_dir());assert!(!old.join("inner").join("materialized").exists());Ok(())
}
#[cfg(test)]
mod historical_content_key_availability_tests {
 use super::*;
 use cloudsync_base::logical_object::{Manifest,ManifestCodec,ObjectRef};
 use cloudsync_formats::streaming_object::{StreamingObjectStore,prepare_stream,publish_stream,read_committed_stream};
 use std::{cell::{Cell,RefCell},collections::BTreeMap,io::{Cursor,Write},path::Path};
 use wps365_sdk::transform::ExpectedLogical;
 struct Store{b:Binding,obj:RefCell<BTreeMap<String,Vec<u8>>>,meta:RefCell<BTreeMap<u64,Vec<u8>>>,reads:Cell<usize>}
 impl StreamingObjectStore for Store{
   fn permits(&self,b:&Binding,path:&str)->bool{b==&self.b&&path=="docs/fixture.bin"}
   fn conditional_publication(&self)->bool{true}
   fn create_immutable_file(&self,r:&ObjectRef,p:&Path)->Result<()>{
     let data=std::fs::read(p)?;
     ensure!(data.len() as u64==r.size&&blake3::hash(&data).to_hex().as_str()==r.id,"bad synthetic object");
     let mut o=self.obj.borrow_mut();
     if let Some(prior)=o.get(&r.id){ensure!(prior==&data,"immutable collision")}else{o.insert(r.id.clone(),data);}
     Ok(())
   }
   fn read_immutable(&self,r:&ObjectRef,out:&mut dyn Write)->Result<u64>{
     self.reads.set(self.reads.get()+1);
     let o=self.obj.borrow();let b=o.get(&r.id).context("object absent")?;out.write_all(b)?;Ok(b.len() as u64)
   }
   fn read_generation(&self,g:u64,limit:usize)->Result<Vec<u8>>{
     let b=self.meta.borrow().get(&g).cloned().context("manifest absent")?;ensure!(b.len()<=limit);Ok(b)
   }
   fn publish_generation(&self,expected:u64,sealed:&[u8])->Result<()>{
     let mut m=self.meta.borrow_mut();ensure!(m.keys().next_back().copied().unwrap_or(0)==expected,"CAS");
     m.insert(expected+1,sealed.to_vec());Ok(())
   }
 }
 fn identity(b:&[u8])->ExpectedLogical{ExpectedLogical{len:b.len() as u64,blake3:*blake3::hash(b).as_bytes()}}
 #[test]
 fn legacy_content_route_rejects_wrong_binding_version_and_modes()->Result<()>{
   use cloudsync_base::processor_policy::{Effective,Policy,ManagedWriteRecipe,Compression as PCompression};
   let repo_id=blake3::hash(b"synthetic legacy route guard").to_hex().to_string();
   let b=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
   let p=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:b.clone(),repo_id,parameters:PublicParameters{scheme:1,salt:[61;32],key_version:1},compression:Compression::Gzip,content_crypt:true};
   let k=keys(&p,"synthetic legacy route guard only")?;
   let policy=Policy::new(b.clone(),Effective{content_crypt:true,compress:PCompression::Gzip,..Effective::default()},vec![])?;
   let recipe=ManagedWriteRecipe::freeze(&policy,&b,"docs/fixture.bin",true,true,1,0,&ManagedWriteRecipe::policy_digest(&policy)?)?;
   assert!(k.legacy_content_for_recipe(&p,&recipe)?.is_some());
   let mut wrong=recipe.clone();wrong.key_version=Some(2);assert!(k.legacy_content_for_recipe(&p,&wrong).is_err());
   let mut wrong=recipe.clone();wrong.key_version=None;assert!(k.legacy_content_for_recipe(&p,&wrong).is_err());
   let mut wrong=recipe.clone();wrong.naming=PlainNaming::RcloneNoSuffix;assert!(k.legacy_content_for_recipe(&p,&wrong).is_err());
   let mut wrong=recipe.clone();wrong.requested=StreamMode::Zstd;assert!(k.legacy_content_for_recipe(&p,&wrong).is_err());
   let mut wrong=recipe.clone();wrong.policy_revision=2;assert!(k.legacy_content_for_recipe(&p,&wrong).is_err());
   let mut wrong=recipe.clone();wrong.binding=Binding::new("managed-local","different","different").map_err(|_|anyhow::anyhow!("fixture binding"))?;assert!(k.legacy_content_for_recipe(&p,&wrong).is_err());
   let mut wrong_profile=p.clone();wrong_profile.parameters.salt=[62;32];assert!(k.legacy_content_for_recipe(&wrong_profile,&recipe).is_err());
   let mut clear=p.clone();clear.content_crypt=false;
   assert!(k.legacy_content_for_recipe(&clear,&recipe).is_err());
   let policy=Policy::new(b.clone(),Effective{compress:PCompression::Gzip,..Effective::default()},vec![])?;
   let recipe=ManagedWriteRecipe::freeze(&policy,&b,"docs/fixture.bin",true,true,1,0,&ManagedWriteRecipe::policy_digest(&policy)?)?;
   assert!(k.legacy_content_for_recipe(&clear,&recipe)?.is_none());assert!(k.read_content().is_some());
   let mut wrong=recipe.clone();wrong.key_version=Some(1);assert!(k.legacy_content_for_recipe(&clear,&wrong).is_err());
   Ok(())
 }
 #[test]
 fn configured_historical_key_survives_new_write_default_off()->Result<()>{
   let repo_id=blake3::hash(b"only synthetic repository").to_hex().to_string();
   let b=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
   let enabled=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:b.clone(),repo_id,parameters:PublicParameters{scheme:1,salt:[42;32],key_version:1},compression:Compression::Raw,content_crypt:true};
   let mut disabled=enabled.clone();disabled.content_crypt=false;
   let master="only synthetic fixture master";
   let old=keys(&enabled,master)?;let next=keys(&disabled,master)?;
   assert!(old.write_content(&enabled).is_some());assert!(next.write_content(&disabled).is_none());assert!(next.read_content().is_some());
   let store=Store{b:b.clone(),obj:RefCell::new(BTreeMap::new()),meta:RefCell::new(BTreeMap::new()),reads:Cell::new(0)};
   let stage=tempfile::tempdir()?;
   let bytes1=b"encrypted original fixture";let bytes2=b"plaintext newer fixture";
   let p1=prepare_stream(b.clone(),"docs/fixture.bin",Cursor::new(bytes1),identity(bytes1),StreamMode::Raw,PlainNaming::RcloneBinSuffix,true,old.write_content(&enabled),Some(1),1,limits(),stage.path())?;
   let m1=publish_stream(&store,&p1,0,old.write_content(&enabled),&old.manifest,limits(),stage.path())?;
   assert!(m1.record.content_crypt&&m1.record.key_version==Some(1));
   let old_objects=store.obj.borrow().clone();let old_manifest=store.meta.borrow()[&1].clone();
   let p2=prepare_stream(b.clone(),"docs/fixture.bin",Cursor::new(bytes2),identity(bytes2),StreamMode::Raw,PlainNaming::RcloneNoSuffix,false,next.write_content(&disabled),None,2,limits(),stage.path())?;
   let m2=publish_stream(&store,&p2,1,next.write_content(&disabled),&next.manifest,limits(),stage.path())?;
   assert!(!m2.record.content_crypt&&m2.record.key_version.is_none());
   let old_read=read_committed_stream(&store,&b,"docs/fixture.bin",1,next.read_content(),&next.manifest,limits(),stage.path())?;
   assert_eq!(&std::fs::read(old_read.path())?[..],bytes1);
   let new_read=read_committed_stream(&store,&b,"docs/fixture.bin",2,next.read_content(),&next.manifest,limits(),stage.path())?;
   assert_eq!(&std::fs::read(new_read.path())?[..],bytes2);
   let wrong=keys(&disabled,"only synthetic wrong master")?;let n=store.reads.get();
   assert!(read_committed_stream(&store,&b,"docs/fixture.bin",1,wrong.read_content(),&wrong.manifest,limits(),stage.path()).is_err());assert_eq!(store.reads.get(),n);
   let mut unknown=m1.clone();unknown.record.key_version=Some(2);
   assert!(ManifestCodec::seal(&next.manifest,&unknown).is_err());
   let mut different=disabled.clone();different.parameters.key_version=2;assert!(keys(&different,master).is_err());
   assert_eq!(store.meta.borrow()[&1],old_manifest);
   for (id,old) in old_objects{assert_eq!(store.obj.borrow()[&id],old);}
   Ok(())
 }

 // Deliberately test-only: freeze receives an injected control-plane witness.
 // A loaded local policy is NOT itself authority to activate that policy.
 #[test]
 fn frozen_path_recipe_drives_real_stream_and_preserves_prior_generation()->Result<()> {
   use cloudsync_base::processor_policy::{Policy,Effective,Patch,Rule,Kind,Compression as PCompression,ManagedWriteRecipe,LocalProcessorPolicyStore};
   let repo_id=blake3::hash(b"synthetic per-path stream repo").to_hex().to_string();
   let b=Binding::new("managed-local",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("fixture binding"))?;
   let p=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:b.clone(),repo_id,parameters:PublicParameters{scheme:1,salt:[53;32],key_version:1},compression:Compression::Raw,content_crypt:false};
   let k=keys(&p,"synthetic per-path stream master")?;
   let policies=tempfile::tempdir()?;
   let ps=LocalProcessorPolicyStore::open(policies.path().to_path_buf(),b.clone(),Effective::default())?;
   let first=Policy::new(b.clone(),Effective::default(),vec![Rule{kind:Kind::Directory,path:"docs".into(),patch:Patch{content_crypt:Some(true),compress:Some(PCompression::Gzip),..Patch::default()}}])?;
   let first=ps.apply(0,Some(first),true)?.unwrap();
   let floor1=(first.revision(),ManagedWriteRecipe::policy_digest(&first)?); // fixture witness only
   let path="docs/fixture.bin";
   let old=ManagedWriteRecipe::freeze(&first,&b,path,true,true,1,floor1.0,&floor1.1)?;
   let frozen=serde_json::to_vec(&old)?;
   assert!(old.content_crypt&&old.key_version==Some(1));
   assert!(k.write_content(&p).is_none()); // proves why global default cannot choose the route.
   // Actual persisted desired policy is not activated by the legacy write route.
   assert!(k.legacy_content_for_recipe(&p,&old).is_err());
   let select=|r:&ManagedWriteRecipe|->Result<Option<&RcloneCrypt>>{
      ensure!(r.binding==b&&r.path==path,"fixture scope mismatch");
      match (r.content_crypt,r.key_version){(false,None)=>Ok(None),(true,Some(1))=>Ok(k.read_content()),_=>anyhow::bail!("unsupported fixture recipe key")}
   };
   let store=Store{b:b.clone(),obj:RefCell::new(BTreeMap::new()),meta:RefCell::new(BTreeMap::new()),reads:Cell::new(0)};
   let stage=tempfile::tempdir()?;
   let old_bytes=b"old old old old old old".repeat(1024);
   let prep=prepare_stream(b.clone(),path,Cursor::new(&old_bytes[..]),identity(&old_bytes),old.requested,old.naming,old.content_crypt,select(&old)?,old.key_version,old.policy_revision,limits(),stage.path())?;
   let m1=publish_stream(&store,&prep,0,select(&old)?,&k.manifest,limits(),stage.path())?;
   assert!(old.matches_record(&m1.record));
   assert!(matches!(&m1.record.layout,cloudsync_base::logical_object::Layout::CompatiblePair{actual_mode:2}));
   let history=store.meta.borrow()[&1].clone();let objects=store.obj.borrow().clone();
   let replacement=Policy::new(b.clone(),Effective::default(),vec![])?;
   let second=ps.apply(floor1.0,Some(replacement),true)?.unwrap();
   assert!(ManagedWriteRecipe::freeze(&second,&b,path,true,true,1,floor1.0,&floor1.1).is_err());
   let floor2=(second.revision(),ManagedWriteRecipe::policy_digest(&second)?); // new independent fixture witness
   let next=ManagedWriteRecipe::freeze(&second,&b,path,true,true,1,floor2.0,&floor2.1)?;
   // Even a persisted policy that resolves to the same global settings is not a legacy activation.
   assert!(!next.content_crypt&&next.requested==StreamMode::Raw);
   assert!(next.policy_revision>1&&k.legacy_content_for_recipe(&p,&next).is_err());
   let recovered:ManagedWriteRecipe=serde_json::from_slice(&frozen)?;
   assert_eq!(recovered,old);assert!(recovered.matches_record(&m1.record));assert!(!next.matches_record(&m1.record));
   let mut bad=recovered.clone();bad.key_version=Some(2);assert!(select(&bad).is_err());
   let new_bytes=b"new clear synthetic replacement";
   let prep=prepare_stream(b.clone(),path,Cursor::new(&new_bytes[..]),identity(new_bytes),next.requested,next.naming,next.content_crypt,select(&next)?,next.key_version,next.policy_revision,limits(),stage.path())?;
   let m2=publish_stream(&store,&prep,1,select(&next)?,&k.manifest,limits(),stage.path())?;
   assert!(next.matches_record(&m2.record));assert!(!old.matches_record(&m2.record));
   assert!(matches!(&m2.record.layout,cloudsync_base::logical_object::Layout::CompatibleSingle));
   let old_read=read_committed_stream(&store,&b,path,1,k.read_content(),&k.manifest,limits(),stage.path())?;
   let new_read=read_committed_stream(&store,&b,path,2,k.read_content(),&k.manifest,limits(),stage.path())?;
   assert_eq!(fs::read(old_read.path())?,old_bytes);assert_eq!(fs::read(new_read.path())?.as_slice(),new_bytes);
   assert_eq!(store.meta.borrow()[&1],history);for (id,bytes) in objects{assert_eq!(store.obj.borrow()[&id],bytes);}
   Ok(())
 }
}

// Dormant authenticated-session boundary. These are current local session facts,
// NOT a portable item witness, active preview policy, HTTP grant, or startup
// attachment. Only a live authenticated ManagedSession can construct this.
#[derive(PartialEq,Eq)]
pub(crate) struct ManagedPreviewSessionFacts { session_id:String,
 binding:Binding,repo_id:String,workspace_id:String,repository_id:String,state_id:String,
 catalog_generation:u64,key_version:u32,
}
pub(crate) struct ManagedPreviewSessionBoundary<'a>{
 session:&'a ManagedSession,
 facts:ManagedPreviewSessionFacts,
}
impl ManagedSession {
 fn current_preview_session_facts(&self)->Result<ManagedPreviewSessionFacts>{
  let (state,current)=self.read_current_profile()?;
  ensure!(state==self.state&&current==self.profile,"managed preview session profile changed");
  let p=&self.profile;
  ensure!(self.keys.binding==p.public.binding&&self.keys.parameters==p.public.parameters,
     "managed preview session key binding changed");
  let r=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;
  let g=r.catalog_latest(&self.keys.catalog)?;
  ensure!(g>0,"managed preview authenticated catalog unavailable");
  let c=r.read_catalog(g,&self.keys.catalog)?;
  ensure!(c.generation()==g,"managed preview authenticated catalog generation changed");
  let (state_after,current_after)=self.read_current_profile()?;
  ensure!(state_after==state&&current_after==current&&r.catalog_latest(&self.keys.catalog)?==g,
    "managed preview session observation changed");
  Ok(ManagedPreviewSessionFacts{session_id:self.preview_session_id.clone(),binding:p.public.binding.clone(),repo_id:p.public.repo_id.clone(),
     workspace_id:p.workspace_id.clone(),repository_id:p.repository_id.clone(),state_id:p.state_id.clone(),
     catalog_generation:g,key_version:p.public.parameters.key_version})
 }
 pub(crate) fn preview_session_boundary(&self)->Result<ManagedPreviewSessionBoundary<'_>>{
  let facts=self.current_preview_session_facts()?;
  Ok(ManagedPreviewSessionBoundary{session:self,facts})
 }
}
impl ManagedPreviewSessionBoundary<'_>{
 // Observed equality, not a filesystem lease or a linearizable remote grant.
 pub(crate) fn checked_facts(&self)->Result<&ManagedPreviewSessionFacts>{
  ensure!(self.session.current_preview_session_facts()?==self.facts,
    "managed preview session facts no longer current");
  Ok(&self.facts)
 }
}

// Optional *local observation* of the same content, never a remotely
// authenticated source modification timestamp or a renderer-policy grant.
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct ManagedPreviewCatalogObservation {
    item:crate::local_managed_repository::AuthenticatedCatalogPreviewMetadata,
    local_content_verified_modified_ns:Option<u64>,
}
impl ManagedPreviewCatalogObservation {
    pub(crate) fn item(&self)->&crate::local_managed_repository::AuthenticatedCatalogPreviewMetadata{&self.item}
    pub(crate) fn local_content_verified_modified_ns(&self)->Option<u64>{self.local_content_verified_modified_ns}
}
const PREVIEW_METADATA_LOCAL_READ_LIMIT:u64=64*1024*1024;
fn observe_local_preview_modified(a:&ProfileAuthority,item:&crate::local_managed_repository::AuthenticatedCatalogPreviewMetadata)->Result<u64>{
    use std::time::UNIX_EPOCH;
    ensure!(item.size()<=PREVIEW_METADATA_LOCAL_READ_LIMIT,"preview metadata local observation limit");
    a.work_ok()?;let path=workspace_target(a,item.path(),false)?;
    let mut lease=security::open_preview_metadata_read(&a.workspace,&path)?;
    let before=lease.file().metadata()?;ensure!(before.len()==item.size(),"preview local size differs from catalog");
    let modified=before.modified()?;let mut n=0u64;let mut hash=blake3::Hasher::new();let mut buffer=[0u8;65536];
    loop{let k=lease.file().read(&mut buffer)?;if k==0{break}n=n.checked_add(k as u64).context("preview local length overflow")?;ensure!(n<=item.size(),"preview local size changed");hash.update(&buffer[..k]);}
    let after=lease.file().metadata()?;lease.verify()?;a.work_ok()?;
    ensure!(after.len()==before.len()&&after.modified()?==modified&&n==item.size()&&hash.finalize().to_hex().as_str().eq_ignore_ascii_case(item.digest()),"preview local content differs from catalog");
    let ns=modified.duration_since(UNIX_EPOCH)?.as_nanos();ensure!(ns<=u64::MAX as u128,"preview local timestamp range");Ok(ns as u64)
}
impl ManagedSession {
    /// A future trusted owner may read current catalog identity and optionally
    /// request a bounded local-content observation. Neither is a preview grant.
    /// Old catalog source time and active renderer policy remain explicitly None.
    pub(crate) fn observe_preview_catalog_metadata(&self,path:&str,observe_local:bool)->Result<Option<ManagedPreviewCatalogObservation>>{
        ensure!(valid_path(path)&&!reserved_index(path),"invalid preview metadata path");
        let facts=self.current_preview_session_facts()?;let p=&self.profile;
        let repo=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&self.authority)?;
        let Some(item)=repo.current_preview_catalog_metadata(&self.keys.catalog,facts.catalog_generation,path)? else{
            ensure!(self.current_preview_session_facts()?==facts,"preview metadata session changed");return Ok(None)
        };
        let local_content_verified_modified_ns=if observe_local{observe_local_preview_modified(&self.authority,&item).ok()}else{None};
        ensure!(self.current_preview_session_facts()?==facts&&repo.current_preview_catalog_metadata(&self.keys.catalog,facts.catalog_generation,path)?.as_ref()==Some(&item),"preview metadata session/catalog changed");
        Ok(Some(ManagedPreviewCatalogObservation{item,local_content_verified_modified_ns}))
    }
}
// Intentionally deny both item/native worker witnesses. Catalog records lack
// source modified time and no active renderer policy or shared publication grant
// exists here. A future separately authenticated owner must implement those
// observations; this boundary is never sufficient to attach a server by itself.
impl crate::local_managed_repository::AuthenticatedManagedPreviewWitness for ManagedPreviewSessionBoundary<'_>{}

// Typed future host composition, not a request/env/path-selected grant.
// A real authenticated managed owner must implement current_scope AND item
// and worker observations; the local session facts above never suffice.
impl ManagedPreviewSessionFacts{
 // Only non-secret immutable session facts; scope owner still needs an
 // independent current item/version, policy and shared publication grant.
 // Correlates an independently authorized owner with a single authenticated open.
 pub(crate) fn owner_session_id(&self)->&str{&self.session_id}
 pub(crate) fn http_repository_binding(&self)->(&Binding,&str){(&self.binding,&self.repo_id)}
 pub(crate) fn http_local_root_identity(&self)->&str{&self.workspace_id}
 pub(crate) fn http_catalog_generation(&self)->u64{self.catalog_generation}
 pub(crate) fn http_key_version(&self)->u32{self.key_version}
}
pub(crate) trait ManagedPreviewHttpSessionAuthority:
    crate::local_managed_repository::AuthenticatedManagedPreviewWitness+Send+'static{
 fn current_scope(&self,_facts:&ManagedPreviewSessionFacts)->Option<crate::local_managed_repository::ManagedPreviewScope>{None}
}
struct SessionBoundHttpWitness<W:ManagedPreviewHttpSessionAuthority>{
 state:PathBuf,profile:Profile,facts:ManagedPreviewSessionFacts,
 family:Arc<ManagedFamilyLease>,
 scope:crate::local_managed_repository::ManagedPreviewScope,owner:W,retired:std::cell::Cell<bool>,
}
fn matching_preview_scope(facts:&ManagedPreviewSessionFacts,scope:&crate::local_managed_repository::ManagedPreviewScope)->bool{
 scope.valid()&&scope.owner_session==facts.session_id&&scope.profile.root_identity==facts.workspace_id&&
 scope.key_version==facts.key_version
}
impl<W:ManagedPreviewHttpSessionAuthority> SessionBoundHttpWitness<W>{
 fn current(&self)->bool{
  // Once a logout or scope change has been observed, restoring the old
  // profile or owner record must not resurrect this attachment.
  if self.retired.get(){return false}
  let live=existing_profile_registered(&self.family).is_ok_and(|(state,profile)|
   state==self.state&&profile==self.profile&&matching_preview_scope(&self.facts,&self.scope)&&
   self.owner.current_scope(&self.facts).as_ref()==Some(&self.scope));
  if !live{self.retired.set(true)}
  live
 }
 fn matches(&self,w:&crate::local_managed_repository::ManagedPreviewWitness,path:&str)->bool{
  w.scope==self.scope&&w.repo_id==self.facts.repo_id&&w.catalog_generation==self.facts.catalog_generation&&
     w.current.relative_path==path&&w.current.profile==self.scope.profile&&self.current()
 }
}
impl<W:ManagedPreviewHttpSessionAuthority> crate::local_managed_repository::AuthenticatedManagedPreviewWitness for SessionBoundHttpWitness<W>{
 fn current_witness(&self,scope:&crate::local_managed_repository::ManagedPreviewScope,path:&str)->Option<crate::local_managed_repository::ManagedPreviewWitness>{
  if scope!=&self.scope||!cloudsync_formats::desktop_preview::valid_path(path)||!self.current(){return None}
  let w=self.owner.current_witness(scope,path)?;
  self.matches(&w,path).then_some(w)
 }
 fn current_native_worker_grant(&self,w:&crate::local_managed_repository::ManagedPreviewWitness)->Option<crate::local_managed_repository::ManagedNativePreviewWorkerGrant>{
  if !self.matches(w,&w.current.relative_path){return None}
  let g=self.owner.current_native_worker_grant(w)?;
  (g.witness==*w&&self.matches(w,&w.current.relative_path)).then_some(g)
 }
}
/// Non-clone host lease retains revocation capability through the server run.
/// A cancelled run, startup failure or Drop revokes all router clones. In-flight
/// blocking reads can retain key material until their observed final check,
/// which is not atomic backend revocation or immediate memory erasure.
pub struct ManagedPreviewHttpHost<S>{
 server:S,lifetime:crate::local_managed_repository::ManagedThumbnailOwnerLifetime,
}
impl<S:ThumbnailServer> ManagedPreviewHttpHost<S>{
 // Retain before moving the host into run. Logout never retains derived keys.
 pub fn logout_handle(&self)->crate::local_managed_repository::ManagedThumbnailLogout{
  self.lifetime.logout_handle()
 }
 pub fn revoke(&self){self.lifetime.revoke();}
 pub fn router(&self)->axum::Router{self.server.router()}
 pub fn server(&self)->&S{&self.server}
 pub async fn run(self,options:cloudsync_engine::listener::ListenOptions,interval:std::time::Duration)->Result<()>{
  let Self{server,lifetime}=self;
  let result=server.run(options,interval).await;
  lifetime.revoke();result
 }
}
impl ManagedSession{
 /// Consumes derived keys exactly once; no new master input, cloning, env
 /// lookup, raw key export or implicit fallback. A changed catalog generation
 /// remains denied until a newly authenticated attachment is made.
 pub(crate) fn into_authorized_thumbnail_host<S:ThumbnailServer,W:ManagedPreviewHttpSessionAuthority>(
   self,server:S,owner:W)->Result<ManagedPreviewHttpHost<S>>{
  use crate::local_managed_repository::ManagedThumbnailHttpOwner;
  let facts=self.current_preview_session_facts()?;
  let scope=owner.current_scope(&facts).context("managed thumbnail owner has no active scope")?;
  ensure!(matching_preview_scope(&facts,&scope)&&server.workspace().root==self.profile.workspace,
    "managed thumbnail authenticated scope or server workspace mismatch");
  server.workspace().verify()?;
  // Keep the same registered owner lease for subsequent HTTP scope checks.
  let family=self.authority.family.as_ref().context("registered CloudSync family route required")?.clone();
  let witness=SessionBoundHttpWitness{state:self.state,profile:self.profile,
    family,facts,scope:scope.clone(),owner,retired:std::cell::Cell::new(false)};
  ensure!(witness.current(),"managed thumbnail owner scope revoked");
  let Keys{catalog,manifest,content,binding,parameters}=self.keys;
  ensure!(binding==witness.profile.public.binding&&parameters==witness.profile.public.parameters,
    "managed thumbnail key binding changed");
  drop(content); // HTTP preview need not keep the separate logical content key.
  let repo=witness.profile.repository.clone();let repo_id=witness.profile.public.repo_id.clone();
  let typed=ManagedThumbnailHttpOwner::new(server.workspace(),repo,binding,repo_id,scope,self.authority,witness,catalog,manifest)?;
  let (source,lifetime)=typed.into_lifetime();let server=server.attach(source)?;
  Ok(ManagedPreviewHttpHost{server,lifetime})
 }
}

#[cfg(all(test,windows))]
mod managed_preview_session_boundary_tests{
 use super::*;
 use crate::local_managed_repository::{AuthenticatedManagedPreviewWitness,ManagedPreviewScope};
 #[test]
 fn authenticated_session_facts_alone_do_not_grant_managed_preview()->Result<()>{
  let parent=security::existing_dir(&std::env::temp_dir())?;
  let tmp=tempfile::Builder::new().prefix("preview-session-").tempdir_in(&parent)?;
  let base=tmp.path().canonicalize()?.join("private");
  security::create_private(&base)?;
  let workspace=security::new_path(&base.join("workspace"))?;
  security::create_private(&workspace)?;
  let repo=security::new_path(&base.join("repository"))?;
  let state=security::new_path(&base.join("state"))?;
  validate_locations(&workspace,&repo,&state)?;
  let id=random_id()?;
  let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),
    binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,
    repo_id:id,parameters:PublicParameters::generate(1)?,compression:Compression::Raw,content_crypt:true};
  let master="synthetic managed preview session fixture only";
  let k=keys(&public,master)?;
  let a=profile_authority(workspace.clone(),repo.clone(),&public,None,true)?;
  let object=LocalManagedRepository::initialize(&repo,public.binding.clone(),&public.repo_id,&a)?;
  let genesis=object.initialize_catalog(&k.catalog)?;
  assert!(genesis.generation()>0);
  write_new(&public_path(&repo),&public)?;
  let profile=new_profile_state(&state,workspace,repo,public)?;
  drop(object);drop(k);
  assert!(ManagedSession::open_owned_master(&state,Zeroizing::new("wrong synthetic master".into())).is_err());
  let session=ManagedSession::open_owned_master(&state,Zeroizing::new(master.into()))?;
  let boundary=session.preview_session_boundary()?;
  let facts=boundary.checked_facts()?;
  let reopened=ManagedSession::open_owned_master(&state,Zeroizing::new(master.into()))?;
  assert_ne!(facts.owner_session_id(),reopened.current_preview_session_facts()?.owner_session_id());
  assert_eq!(facts.repo_id,profile.public.repo_id);
  assert_eq!(facts.workspace_id,profile.workspace_id);
  assert_eq!(facts.repository_id,profile.repository_id);
  assert_eq!(facts.state_id,profile.state_id);
  assert_eq!(facts.catalog_generation,genesis.generation());
  assert_eq!(facts.key_version,profile.public.parameters.key_version);
  let plausible_request_scope=ManagedPreviewScope{
    profile:cloudsync_formats::desktop_preview::ProfileBinding{profile:"synthetic-profile".into(),root_identity:facts.workspace_id.clone()},
    owner_session:"a".repeat(64),owner_epoch:"b".repeat(64),owner_generation:1,
    active_policy_generation:1,active_policy_revision:1,key_version:facts.key_version,
  };
  assert!(boundary.current_witness(&plausible_request_scope,"docs/fixture.png").is_none());
  // Only own synthetic metadata. Change the state-side public descriptor to
  // break equality with the authenticated repository public descriptor.
  let mut changed=profile.clone();changed.public.compression=Compression::Gzip;
  let old_state=state_path(&state);
  let original=state.join("profile-fixture-original.json");
  ensure!(!original.exists(),"fixture backup occupied");
  fs::rename(&old_state,&original)?;
  write_new(&old_state,&changed)?;
  assert!(boundary.checked_facts().is_err());
  assert!(session.preview_session_boundary().is_err());
  assert!(boundary.current_witness(&plausible_request_scope,"docs/fixture.png").is_none());
  Ok(())
 }
}

// Only a native worker needs a private copy of its source. Pin the ordinary
// file and its workspace ancestors through that copy; render_verified reads
// through EOF before accepting bytes.
struct WorkspacePreviewReader(security::PreviewMetadataReadLease);
impl Read for WorkspacePreviewReader {
 fn read(&mut self,buf:&mut [u8])->std::io::Result<usize>{
  let n=self.0.file().read(buf)?;
  if n==0{self.0.verify().map_err(std::io::Error::other)?;}
  Ok(n)
 }
}
struct WorkspacePreviewSource<'a>{authority:&'a ProfileAuthority,relative:&'a str}
impl WorkspacePreviewSource<'_>{
 fn lease(&self,ticket:&crate::preview_pack::PreviewTicket)->Result<(PathBuf,security::PreviewMetadataReadLease)>{
  let request=ticket.request();
  ensure!(request.path==self.relative&&valid_path(self.relative)&&!reserved_index(self.relative),
    "managed preview source path mismatch");
  let a=self.authority;
  a.work_ok()?;
  let mut path=a.workspace.clone();path.extend(self.relative.split('/'));
  // Reject recall/reparse entries before resolving the final file name.
  let mut lease=security::open_preview_metadata_read(&a.workspace,&path)?;
  safe_workspace_canonical(a,&path)?;
  ensure!(lease.file().metadata()?.len()==request.version.size,"managed preview source size changed");
  lease.verify()?;
  a.work_ok()?;
  Ok((path,lease))
 }
}
impl crate::preview_pack::HydratedSource for WorkspacePreviewSource<'_>{
 fn open_complete_local(&self,ticket:&crate::preview_pack::PreviewTicket)->Result<Box<dyn Read>>{
  Ok(Box::new(WorkspacePreviewReader(self.lease(ticket)?.1)))
 }
 fn open_complete_stable_builtin(&self,ticket:&crate::preview_pack::PreviewTicket)->Result<cloudsync_base::upload_source::StableUploadSource>{
  // The lease only admits the path: it denies writers, the stable source does not.
  let (path,lease)=self.lease(ticket)?;drop(lease);
  Ok(cloudsync_base::upload_source::StableUploadSource::open(&path)?)
 }
}
struct ManagedImageRenderer;
impl crate::preview_pack::TrustedRenderer for ManagedImageRenderer{
 fn supports_stable_builtin(&self)->bool{true}
 fn render_private(&self,input:&Path,max_edge:u32)->Result<crate::preview_pack::RenderedBytes>{
  self.render_stable_builtin(&fs::File::open(input)?,input.extension().and_then(|e|e.to_str()).context("managed image extension")?,max_edge)
 }
 fn render_stable_builtin(&self,input:&fs::File,extension:&str,max_edge:u32)->Result<crate::preview_pack::RenderedBytes>{
  let format=image::ImageFormat::from_extension(extension).context("unsupported managed image")?;
  ensure!(matches!(format,image::ImageFormat::Png|image::ImageFormat::Jpeg),"unsupported managed image");
  let mut limits=image::Limits::default();
  limits.max_image_width=Some(8192);limits.max_image_height=Some(8192);limits.max_alloc=Some(64*1024*1024);
  let mut reader=image::ImageReader::with_format(std::io::BufReader::with_capacity(128*1024,
   cloudsync_engine::proof_stream::ProofStream::new(input)?),format);
  reader.limits(limits);
  let image=reader.decode()?;
  let scaled=if image.width().max(image.height())>max_edge{image.thumbnail(max_edge,max_edge)}else{image};
  let mut out=std::io::Cursor::new(Vec::new());
  scaled.write_to(&mut out,image::ImageFormat::Png)?;
  Ok(crate::preview_pack::RenderedBytes{bytes:out.into_inner(),mime:"image/png".into()})
 }
}
#[cfg(all(test,windows))]
mod managed_preview_publisher_tests{
 use super::*;
 use cloudsync_formats::desktop_preview::ProfileBinding;
 use crate::local_managed_repository::ManagedPreviewScope;
 fn number(v:&serde_json::Value,k:&str)->Result<u64>{v.get(k).and_then(|x|x.as_u64()).context("fixture numeric receipt")}
 fn text(v:&serde_json::Value,k:&str)->Result<String>{Ok(v.get(k).and_then(|x|x.as_str()).context("fixture string receipt")?.to_owned())}

 #[test]
 fn authenticated_catalog_preview_metadata_is_additive_no_grant_and_optional_local_observation()->Result<()>{
  ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"fixture safety policy");
  let temp=security::existing_dir(&std::env::temp_dir())?;
  let t=tempfile::Builder::new().prefix("preview-meta-").tempdir_in(&temp)?;let base=t.path().canonicalize()?.join("private");
  security::create_private(&base)?;
  let workspace=security::new_path(&base.join("workspace"))?;security::create_private(&workspace)?;
  let repo_path=security::new_path(&base.join("repo"))?;let state=security::new_path(&base.join("state"))?;
  validate_locations(&workspace,&repo_path,&state)?;
  use cloudsync_base::processor_family::ProcessorFamily;
  use cloudsync_engine::{processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
  let registry=Registry::owned_fixture(&t)?;
  let cfg:cloudsync_store::remote_store::Config=serde_json::from_value(serde_json::json!({
   "backend":"local","processor_family":"cloudsync","options":{"root":repo_path},"credentials":{}
  }))?;
  let route=|fresh:bool|->Result<ManagedFamilyPreflight>{
   let registered=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"preview-metadata-fixture",
    &workspace,&state,"managed-local",false,ProcessorFamily::CloudSync,&cfg,fresh)?;
   ManagedFamilyPreflight::new(registered,cfg.clone(),&workspace,&state,fresh.then_some(repo_path.as_path()),
     "managed-local",fresh,fresh,fresh)
  };
  let id=random_id()?;let pubp=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("fixture binding"))?,repo_id:id,parameters:PublicParameters::generate(1)?,compression:Compression::Raw,content_crypt:true};
  let master="synthetic preview catalog metadata fixture only";
  let plan=route(true)?;plan.require_ordinary_creation(true)?;
  let lease=Arc::new(plan.open()?);lease.require_creation(true)?;
  assert!(lease.workspace().state.join("state.db").is_file());
  let k=keys(&pubp,master)?;
  let a=profile_authority_impl(Some(lease.clone()),workspace.clone(),repo_path.clone(),&pubp,
   Some((lease.workspace().state.clone(),security::identity(&lease.workspace().state,true)?)),true)?;
  let repo=LocalManagedRepository::initialize(&repo_path,pubp.binding.clone(),&pubp.repo_id,&a)?;let genesis=repo.initialize_catalog(&k.catalog)?;write_new(&public_path(&repo_path),&pubp)?;
  let profile=new_registered_profile_state(&lease,pubp.clone())?;
  drop(repo);drop(k);drop(a);drop(lease);
  // The state-only entry is still rejected. Reopen only the exact existing
  // registered fixture owner, with no concurrent live workspace owner and
  // no real user registry or process-global credential/environment changes.
  assert!(ManagedSession::open_owned_master(&state,Zeroizing::new(master.into())).is_err());
  let session=ManagedSession::open_registered_master(Arc::new(route(false)?.open_existing()?),Zeroizing::new(master.into()))?;
  let parent=session.execute(Action::MakeDirectory{path:"Projects".into(),expected:genesis.generation()})?;
  let dir=session.execute(Action::MakeDirectory{path:"Projects/Docs".into(),expected:number(&parent,"generation")?})?;
  security::create_private(&workspace.join("Projects"))?;security::create_private(&workspace.join("Projects/Docs"))?;
  let relative="Projects/Docs/fixture.pdf";let source=workspace.join(relative);let raw=b"synthetic metadata bytes only, never rendered";
  security::fixture_write_owned_file(&source,raw)?;
  let put=session.execute(Action::Put{path:relative.into(),expected:number(&dir,"generation")?})?;assert_eq!(text(&put,"status")?,"committed");let generation=number(&put,"generation")?;
  let before_list=session.execute(Action::List)?;
  let repo=LocalManagedRepository::open(&repo_path,pubp.binding.clone(),&pubp.repo_id,&session.authority)?;
  let prior_json=serde_json::to_vec(&repo.read_catalog(generation,&session.keys.catalog)?)?;assert_eq!(repo.latest_pack()?,0);
  let meta=session.observe_preview_catalog_metadata(relative,false)?.context("authenticated item metadata")?;
  let item=meta.item();assert_eq!(item.generation(),generation);assert_eq!(item.path(),relative);assert_eq!(item.logical_id(),text(&put,"id")?);assert_eq!(item.content_version(),text(&put,"proposal")?);
  assert_eq!(item.directory_id(),text(&dir,"id")?);assert_eq!(item.parent_id(),text(&parent,"id")?);assert_eq!(item.size(),raw.len() as u64);assert_eq!(item.digest(),blake3::hash(raw).to_hex().as_str());
  assert!(item.source_modified_ns().is_none()&&item.renderer_policy().is_none()&&meta.local_content_verified_modified_ns().is_none());
  let local=session.observe_preview_catalog_metadata(relative,true)?.context("local optional item")?;assert_eq!(local.item(),item);assert!(local.local_content_verified_modified_ns().is_some());assert!(local.item().source_modified_ns().is_none()&&local.item().renderer_policy().is_none());
  let scope=ManagedPreviewScope{profile:ProfileBinding{profile:"metadata-fixture".into(),root_identity:profile.workspace_id},owner_session:"1".repeat(64),owner_epoch:"2".repeat(64),owner_generation:1,active_policy_generation:1,active_policy_revision:1,key_version:1};
  use crate::local_managed_repository::AuthenticatedManagedPreviewWitness;let boundary=session.preview_session_boundary()?;assert!(boundary.current_witness(&scope,relative).is_none());
  assert!(session.observe_preview_catalog_metadata("Projects/Docs/missing.pdf",true)?.is_none());assert!(session.observe_preview_catalog_metadata("projects/docs/fixture.pdf",true)?.is_none());
  assert!(session.observe_preview_catalog_metadata("../outside.pdf",true).is_err());
  fs::write(&source,b"different local bytes")?;let mismatch=session.observe_preview_catalog_metadata(relative,true)?.context("catalog remains authenticated")?;assert!(mismatch.local_content_verified_modified_ns().is_none());assert_eq!(mismatch.item(),item);
  fs::remove_file(&source)?;let absent=session.observe_preview_catalog_metadata(relative,true)?.context("catalog only item")?;assert!(absent.local_content_verified_modified_ns().is_none());assert_eq!(absent.item(),item);
  assert_eq!(session.execute(Action::List)?,before_list);assert_eq!(serde_json::to_vec(&repo.read_catalog(generation,&session.keys.catalog)?)?,prior_json);assert_eq!(repo.latest_pack()?,0);
  assert!(repo.current_preview_catalog_metadata(&session.keys.catalog,generation-1,relative).is_err());
  Ok(())
 }
}

#[cfg(test)]
mod managed_preview_http_host_boundary_tests{
 use super::*;
 use cloudsync_formats::desktop_preview::ProfileBinding;
 use crate::local_managed_repository::{ManagedPreviewScope,AuthenticatedManagedPreviewWitness};
 struct Denied;
 impl AuthenticatedManagedPreviewWitness for Denied{}
 impl ManagedPreviewHttpSessionAuthority for Denied{}
 #[test]
 fn session_facts_do_not_imply_http_grant_or_legacy_policy()->Result<()>{
  let facts=ManagedPreviewSessionFacts{session_id:"2".repeat(64),binding:Binding::new("managed-local","synthetic","synthetic").map_err(|_|anyhow::anyhow!("fixture binding"))?,
     repo_id:"1".repeat(64),workspace_id:"synthetic-root".into(),repository_id:"synthetic-repo".into(),
     state_id:"synthetic-state".into(),catalog_generation:1,key_version:1};
  assert!(Denied.current_scope(&facts).is_none());
  let mut scope=ManagedPreviewScope{profile:ProfileBinding{profile:"synthetic-profile".into(),root_identity:"synthetic-root".into()},
     owner_session:"2".repeat(64),owner_epoch:"3".repeat(64),owner_generation:1,
     active_policy_generation:1,active_policy_revision:1,key_version:1};
  assert!(matching_preview_scope(&facts,&scope));
  scope.owner_session="4".repeat(64);assert!(!matching_preview_scope(&facts,&scope));
  scope.owner_session=facts.owner_session_id().into();
  scope.active_policy_revision=0;assert!(!matching_preview_scope(&facts,&scope));
  scope.active_policy_revision=1;scope.profile.root_identity="foreign-root".into();assert!(!matching_preview_scope(&facts,&scope));
  scope.profile.root_identity="synthetic-root".into();scope.key_version=2;assert!(!matching_preview_scope(&facts,&scope));
  Ok(())
 }
}
 #[cfg(all(test,windows))]
 #[test]
 fn registered_family_managed_local_actual_roundtrip() -> Result<()> {
    // A child test process isolates Registry::user and all env-based master
    // inputs. It exercises actual registration/authority DB, not a mock token.
    const CHILD:&str="CLOUDSYNC_REGISTERED_MANAGED_FIXTURE_CHILD";
    if std::env::var_os(CHILD).is_none(){
      let root=tempfile::Builder::new().prefix("cs-mf-").tempdir()?;
      let local=root.path().join("app");security::create_private(&local)?;
      let out=std::process::Command::new(std::env::current_exe()?)
        .args(["--exact","managed_local_profile::registered_family_managed_local_actual_roundtrip","--nocapture"])
        .env(CHILD,root.path()).env("LOCALAPPDATA",&local).output()?;
      ensure!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("REGISTERED_MANAGED_ACTUAL_OK"),
        "registered managed child failed: {} {}",String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr));
      return Ok(())
    }
    use cloudsync_base::processor_family::ProcessorFamily;
    use cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute;
    use cloudsync_store::remote_store::Config;
    let root=security::existing_dir(&std::env::var_os(CHILD).map(PathBuf::from).context("fixture root")?)?;
    let a=root.join("a");let b=root.join("b");let sa=root.join("sa");let sb=root.join("sb");let repo=root.join("repo");
    for dir in [&a,&b]{security::create_private(dir)?;}
    let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":repo},"credentials":{}}))?;
    let plan=|id:&str,w:&Path,s:&Path,fresh:bool,new_repo:bool,cfg:&Config|->Result<ManagedFamilyPreflight>{
      let route=RegisteredWorkspaceRoute::preflight(id,w,s,"managed-local",false,ProcessorFamily::CloudSync,cfg,fresh)?;
      ManagedFamilyPreflight::new(route,cfg.clone(),w,s,fresh.then_some(repo.as_path()),"managed-local",fresh,new_repo,fresh)
    };
    let master="synthetic registered managed roundtrip";
    // Wrong family does not create state or a repository.
    let mut wrong=cfg.clone();wrong.processor_family=ProcessorFamily::Restic;
    assert!(plan("fixture-a",&a,&sa,true,true,&wrong).is_err());
    assert!(!sa.exists()&&!repo.exists());
    std::env::set_var(MASTER_ENV,master);
    let init=run_registered(plan("fixture-a",&a,&sa,true,true,&cfg)?,Action::Init{workspace:a.clone(),repository:repo.clone(),compression:Compression::Raw,content_crypt:false})?;
    assert_eq!(init["generation"],1);assert!(sa.join("state.db").is_file());
    assert!(run(&sa,Action::List).is_err());
    let original=b"real registered CloudSync local content";
    let source=a.join("file.bin");let mut f=security::open_move_locked(&source,true)?;f.write_all(original)?;f.sync_all()?;drop(f);
    std::env::set_var(MASTER_ENV,master);
    let put=run_registered(plan("fixture-a",&a,&sa,false,false,&cfg)?,Action::Put{path:"file.bin".into(),expected:1})?;
    assert_eq!(put["status"],"committed");assert_eq!(put["generation"],2);
    std::env::set_var(MASTER_ENV,"wrong synthetic master");
    assert!(run_registered(plan("fixture-b",&b,&sb,true,false,&cfg)?,Action::Attach{workspace:b.clone(),repository:repo.clone()}).is_err());
    assert!(!sb.exists(), "unauthenticated attach created common owner");
    std::env::set_var(MASTER_ENV,master);
    let attach=run_registered(plan("fixture-b",&b,&sb,true,false,&cfg)?,Action::Attach{workspace:b.clone(),repository:repo.clone()})?;
    assert_eq!(attach["generation"],2);assert!(sb.join("state.db").is_file());
    std::env::set_var(MASTER_ENV,master);
    let get=run_registered(plan("fixture-b",&b,&sb,false,false,&cfg)?,Action::Get{path:"file.bin".into()})?;
    assert_eq!(get["status"],"materialized");assert_eq!(fs::read(b.join("file.bin"))?,original);
    assert!(plan("fixture-b",&b,&sb,false,false,&wrong).is_err());
    assert_eq!(fs::read(&source)?,original);
    println!("REGISTERED_MANAGED_ACTUAL_OK");
    Ok(())
 }
