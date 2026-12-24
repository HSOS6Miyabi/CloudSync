
 //! Explicit managed-local application profile (new repository only).
 //! Manual operations, not an ordinary Direct/CFAPI sync daemon.
 use anyhow::{ensure,Context,Result};
 use serde::{Serialize,Deserialize};
 use std::{fs,io::{Read,Write},path::{Path,PathBuf}};
 use zeroize::Zeroizing;
 use crate::{allow_roots::Binding,local_managed_repository::{Authority,LocalManagedRepository,CatalogKey,PutOutcome},repository_key_codec::{PublicParameters,KeySuite},streaming_object::{self,Limits,VerifiedObject},logical_object::{PlainNaming,StreamMode},model::valid_path};
 use wps365_sdk::transform::{ExpectedLogical,RcloneCrypt};
 use crate::managed_local_security as security;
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
 fn legacy_content_for_recipe(&self,p:&PublicProfile,r:&crate::processor_policy::ManagedWriteRecipe)->Result<Option<&RcloneCrypt>>{
  ensure!(p.binding==self.binding&&p.parameters==self.parameters&&r.binding==p.binding&&r.policy_revision==1&&r.content_crypt==p.content_crypt,"legacy recipe/profile mismatch");
  let requested=match p.compression{Compression::Raw=>StreamMode::Raw,Compression::Gzip=>StreamMode::Gzip,Compression::Zstd=>StreamMode::Zstd};
  ensure!(r.requested==requested,"legacy recipe compression mismatch");
  if r.content_crypt{ensure!(self.parameters.key_version==1&&r.key_version==Some(self.parameters.key_version)&&r.naming==PlainNaming::RcloneBinSuffix,"legacy recipe key version or naming mismatch");}
  else{ensure!(r.key_version.is_none()&&r.naming==PlainNaming::RcloneNoSuffix,"legacy clear recipe key or naming mismatch");}
  Ok(self.write_content(p))
 }
 fn read_content(&self)->Option<&RcloneCrypt>{Some(&self.content)}
}
 fn keys(p:&PublicProfile,master:&str)->Result<Keys>{public_valid(p)?;Ok(Keys{catalog:CatalogKey::new(master,&p.parameters,&p.binding,&p.repo_id)?,manifest:KeySuite::new(master,&p.parameters,&p.binding)?,content:RcloneCrypt::new(master,None)?,binding:p.binding.clone(),parameters:p.parameters.clone()})}
 struct ProfileAuthority{workspace:PathBuf,workspace_id:String,repo:PathBuf,repo_id:String,binding:Binding,state:Option<(PathBuf,String)>,allow_init:bool}
 impl ProfileAuthority{
  fn work_ok(&self)->Result<()>{ensure!(security::identity(&self.workspace,true)?==self.workspace_id,"workspace identity changed");if let Some((path,id))=&self.state{security::private_dir(path)?;ensure!(security::identity(path,true)?==*id,"state identity changed");}Ok(())}
  fn scope(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.binding&&opaque(id)&&valid_path(path)&&!crate::local_apply_contract::reserved(path)&&self.work_ok().is_ok()}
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
 }
 fn profile_authority(workspace:PathBuf,repo:PathBuf,p:&PublicProfile,state:Option<(PathBuf,String)>,allow_init:bool)->Result<ProfileAuthority>{
  let id=security::identity(&workspace,true)?;Ok(ProfileAuthority{workspace,workspace_id:id,repo,repo_id:p.repo_id.clone(),binding:p.binding.clone(),state,allow_init})
 }
 fn validate_locations(workspace:&Path,repo:&Path,state:&Path)->Result<()>{
  ensure!(disjoint(workspace,repo)&&disjoint(workspace,state)&&disjoint(repo,state),"workspace, repository and state must be separate");
  let parent=state.parent().context("state parent")?;let workspace_id=security::identity(workspace,true)?;let parent_id=security::identity(parent,true)?;
  ensure!(volume(&workspace_id)==volume(&parent_id),"workspace and state need same local NTFS volume for no-clobber materialization");Ok(())
 }
 fn new_profile_state(state:&Path,workspace:PathBuf,repo:PathBuf,p:PublicProfile)->Result<Profile>{
  security::create_private(state)?;security::create_private(&state.join("stage"))?;let config=Profile{schema:1,mode:"managed_local_v1".into(),workspace_id:security::identity(&workspace,true)?,repository_id:security::identity(&repo,true)?,state_id:security::identity(state,true)?,workspace,repository:repo,public:p};write_new(&state_path(state),&config)?;Ok(config)
 }
 fn profile_info(p:&Profile,g:u64)->serde_json::Value{serde_json::json!({"mode":p.mode,"repository_id":p.public.repo_id,"generation":g,"compression":p.public.compression,"content_crypt":p.public.content_crypt,"workspace":p.workspace,"repository":p.repository})}
 fn stage_dir(state:&Path)->Result<tempfile::TempDir>{security::private_dir(state)?;let p=state.join("stage");security::private_dir(&p)?;Ok(tempfile::Builder::new().prefix("operation-").tempdir_in(p)?)}
 fn existing_profile(state:&Path)->Result<(PathBuf,Profile)>{
  let state=security::existing_dir(state)?;security::private_dir(&state)?;let p:Profile=read_json(&state_path(&state))?;
  ensure!(p.schema==1&&p.mode=="managed_local_v1"&&security::identity(&state,true)?==p.state_id,"managed profile identity mismatch");public_valid(&p.public)?;
  let workspace=security::existing_dir(&p.workspace)?;let repo=security::existing_dir(&p.repository)?;ensure!(workspace==p.workspace&&repo==p.repository,"managed profile root path changed");
  ensure!(security::identity(&workspace,true)?==p.workspace_id&&security::identity(&repo,true)?==p.repository_id,"managed profile root replaced");
  security::private_dir(&repo)?;validate_locations(&workspace,&repo,&state)?;let pub_disk:PublicProfile=read_json(&public_path(&repo))?;ensure!(pub_disk==p.public,"repository public descriptor changed");Ok((state,p))
 }
 pub fn run(state:&Path,action:Action)->Result<serde_json::Value>{
  match action{
   Action::Init{workspace,repository,compression,content_crypt}=>{let master=secret()?;
    let workspace=security::existing_dir(&workspace)?;empty(&workspace)?;let repo=security::new_path(&repository)?;let state=security::new_path(state)?;validate_locations(&workspace,&repo,&state)?;
    let id=random_id()?;let public=PublicProfile{schema:1,mode:"managed_local_v1".into(),binding:Binding::new("managed-local",&id,&id).map_err(|_|anyhow::anyhow!("invalid repository ID"))?,repo_id:id,parameters:PublicParameters::generate(1)?,compression,content_crypt};
    let k=keys(&public,&master)?;drop(master);let a=profile_authority(workspace.clone(),repo.clone(),&public,None,true)?;let object=LocalManagedRepository::initialize(&repo,public.binding.clone(),&public.repo_id,&a)?;
    let genesis=object.initialize_catalog(&k.catalog)?;write_new(&public_path(&repo),&public)?;
    let p=new_profile_state(&state,workspace,repo,public)?;Ok(profile_info(&p,genesis.generation()))
   },
   Action::Attach{workspace,repository}=>{let master=secret()?;
    let workspace=security::existing_dir(&workspace)?;empty(&workspace)?;let repo=security::existing_dir(&repository)?;security::private_dir(&repo)?;let state=security::new_path(state)?;validate_locations(&workspace,&repo,&state)?;
    let public:PublicProfile=read_json(&public_path(&repo))?;let k=keys(&public,&master)?;drop(master);let a=profile_authority(workspace.clone(),repo.clone(),&public,None,false)?;let object=LocalManagedRepository::open(&repo,public.binding.clone(),&public.repo_id,&a)?;
    let g=object.catalog_latest(&k.catalog)?;ensure!(g>0,"repository has no authenticated genesis");object.read_catalog(g,&k.catalog)?;
    let p=new_profile_state(&state,workspace,repo,public)?;Ok(profile_info(&p,g))
   },
   other=>ManagedSession::open(state)?.execute(other),
  }
 }
 /// A desktop process can retain derived keys for its one authorized profile,
 /// avoiding re-running scrypt per file. Raw master input is dropped at open.
 pub struct ManagedSession{state:PathBuf,profile:Profile,keys:Keys,authority:ProfileAuthority}
 impl ManagedSession{
  pub fn open(state:&Path)->Result<Self>{
   let master=secret()?;let(state,p)=existing_profile(state)?;let k=keys(&p.public,&master)?;drop(master);
   let a=profile_authority(p.workspace.clone(),p.repository.clone(),&p.public,Some((state.clone(),p.state_id.clone())),false)?;
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&a)?;
   let g=object.catalog_latest(&k.catalog)?;ensure!(g>0,"repository has no authenticated genesis");object.read_catalog(g,&k.catalog)?;drop(object);
   Ok(Self{state,profile:p,keys:k,authority:a})
  }

 // Active managed profile v1 has immutable global defaults and no activated
 // persisted per-path policy. Build an explicit trusted legacy genesis recipe
 // through the same resolver; future policy activation must supply a separately
 // durable verified floor, and may not take this legacy branch for old unknown rows.
 fn legacy_write_recipe(&self,path:&str,id:&str)->Result<crate::processor_policy::ManagedWriteRecipe>{
  use crate::processor_policy::{Policy,Effective,Compression as PCompression,ManagedWriteRecipe};
  let p=&self.profile.public;
  ensure!(self.authority.scope(&p.binding,id,path),"managed recipe authority");
  let compress=match p.compression{Compression::Raw=>PCompression::Off,Compression::Gzip=>PCompression::Gzip,Compression::Zstd=>PCompression::Zstd};
  let policy=Policy::new(p.binding.clone(),Effective{content_crypt:p.content_crypt,compress,..Effective::default()},vec![])?;
  let digest=ManagedWriteRecipe::policy_digest(&policy)?;
  Ok(ManagedWriteRecipe::freeze(&policy,&p.binding,path,true,self.keys.read_content().is_some(),p.parameters.key_version,0,&digest)?)
 }
 pub fn execute(&self,other:Action)->Result<serde_json::Value>{
   let(state,current_profile)=existing_profile(&self.state)?;ensure!(state==self.state&&current_profile==self.profile,"managed profile changed; reopen session");
   let(p,k,a)=(&self.profile,&self.keys,&self.authority);let state=&self.state;
   let object=LocalManagedRepository::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,a)?;
   let g=object.catalog_latest(&k.catalog)?;ensure!(g>0,"repository has no authenticated genesis");let current=object.read_catalog(g,&k.catalog)?;
   match other{
     Action::SyncOnce=>Ok(serde_json::to_value(self.sync_once()?)?),
     Action::List=>Ok(serde_json::json!({"profile":profile_info(&p,g),"files":current.files(),"directories":current.directories()})),
     Action::Put{path,expected}=>{
      ensure!(valid_path(&path)&&expected>0,"invalid managed put path/generation");let source=workspace_target(&a,&path,false)?;security::ordinary(&source,false)?;
      let old=object.read_catalog(expected,&k.catalog)?;let id=old.file_by_path(&path).map(|x|x.id).map_or_else(random_id,Ok)?;
      let canonical=old.path(&id).unwrap_or(&path);
      let recipe=self.legacy_write_recipe(canonical,&id)?;let content_key=k.legacy_content_for_recipe(&p.public,&recipe)?;
      let bytes=digest_file(&source,DATA_LIMIT)?;let stage=stage_dir(&state)?;
      let prep=streaming_object::prepare_stream(p.public.binding.clone(),canonical,security::open_regular_read(&source)?,bytes,recipe.requested,recipe.naming,recipe.content_crypt,content_key,recipe.key_version,recipe.policy_revision,limits(),stage.path())?;
      let proposal=random_id()?;let result=object.put_catalog(expected,&id,canonical,&proposal,&prep,content_key,&k.manifest,&k.catalog,limits(),stage.path())?;
      Ok(match result{PutOutcome::Committed{catalog_generation,proposal_id}=>serde_json::json!({"status":"committed","id":id,"proposal":proposal_id,"generation":catalog_generation}),PutOutcome::ConflictRetained{proposal_id,current_generation}=>serde_json::json!({"status":"conflict_retained","id":id,"proposal":proposal_id,"generation":current_generation})})
     },
     Action::Get{path}=>{
      ensure!(valid_path(&path)&&!reserved_index(&path),"invalid or reserved managed get path");let f=current.file_by_path(&path).context("file not found")?;let stage=stage_dir(&state)?;
      let v=object.read_current(&f.id,&f.path,k.read_content(),&k.manifest,&k.catalog,limits(),stage.path())?;materialize(&a,&f.path,&v)?;
      Ok(serde_json::json!({"status":"materialized","id":f.id,"path":f.path,"size":v.len(),"generation":g}))
     },
     Action::History{generation,id,output}=>{
      ensure!(opaque(&id)&&valid_path(&output)&&!reserved_index(&output)&&generation>0,"invalid or reserved history request");let stage=stage_dir(&state)?;
      let v=object.read_history(generation,&id,k.read_content(),&k.manifest,&k.catalog,limits(),stage.path())?;materialize(&a,&output,&v)?;
      Ok(serde_json::json!({"status":"history_materialized","id":id,"path":output,"size":v.len(),"generation":generation}))
     },
     Action::Proposal{id,output}=>{
      ensure!(opaque(&id)&&valid_path(&output)&&!reserved_index(&output),"invalid or reserved proposal request");let stage=stage_dir(&state)?;
      let v=object.read_proposal(&id,k.read_content(),&k.manifest,&k.catalog,limits(),stage.path())?;materialize(&a,&output,&v)?;
      Ok(serde_json::json!({"status":"proposal_materialized","proposal":id,"path":output,"size":v.len()}))
     },
     Action::MakeDirectory{path,expected}=>{
      ensure!(valid_path(&path)&&!reserved_index(&path)&&expected>0,"invalid or reserved directory request");let id=random_id()?;let next=object.create_directory(expected,&id,&path,&k.catalog)?;
      Ok(serde_json::json!({"status":"repository_directory_created","id":id,"path":path,"generation":next.generation(),"current_generation":object.catalog_latest(&k.catalog)?}))
     },
     Action::Rename{from,to,expected}=>{
      ensure!(expected>0&&!reserved_index(&to),"invalid rename generation or reserved destination");let next=object.rename_catalog(expected,&from,&to,&k.catalog)?;
      Ok(serde_json::json!({"status":"repository_renamed","generation":next.generation(),"current_generation":object.catalog_latest(&k.catalog)?}))
     },
     Action::Delete{path,expected}=>{
      ensure!(expected>0,"invalid delete generation");let next=object.delete_catalog(expected,&path,&k.catalog)?;
      Ok(serde_json::json!({"status":"repository_tombstoned","generation":next.generation(),"current_generation":object.catalog_latest(&k.catalog)?}))
     },
     _=>anyhow::bail!("unsupported managed session action"),
   }
  }
 }
 fn reserved_index(path:&str)->bool{crate::local_apply_contract::reserved(path)||path.split('/').any(|p|p.eq_ignore_ascii_case(".cloudsync-work"))||path.split('/').next().is_some_and(|p|p.eq_ignore_ascii_case(".cloudsync-managed-state"))||path.split('/').any(|p|{let p=p.to_ascii_lowercase();[".cloudsync-managed-stage-",".cloudsync-managed-quarantine-"].into_iter().any(|prefix|p.strip_prefix(prefix).and_then(|s|s.strip_suffix(".tmp")).is_some_and(opaque))})}
 fn safe_workspace_canonical(a:&ProfileAuthority,p:&Path)->Result<()>{let canonical=p.canonicalize()?;let relative=canonical.strip_prefix(&a.workspace).context("workspace path escaped")?;ensure!(relative.components().next().is_some(),"empty workspace relative path");for (i,c) in relative.components().enumerate(){let name=c.as_os_str().to_str().context("unsupported local path")?;let folded=name.to_ascii_lowercase();ensure!(!crate::local_apply_contract::reserved(name)&&(i!=0||!folded.eq_ignore_ascii_case(".cloudsync-managed-state"))&&![".cloudsync-managed-stage-",".cloudsync-managed-quarantine-"].into_iter().any(|prefix|folded.strip_prefix(prefix).and_then(|s|s.strip_suffix(".tmp")).is_some_and(opaque)),"reserved workspace location");}Ok(())}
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
 fn materialize(a:&ProfileAuthority,path:&str,v:&VerifiedObject)->Result<()>{
  ensure!(a.root(&a.binding,&a.repo_id,&a.repo),"managed repository authority changed");let target=workspace_target(a,path,true)?;let expected=ExpectedLogical{len:v.len(),blake3:v.digest()};let source=v.path();let prior=digest_file(source,expected.len)?;ensure!(prior.len==expected.len&&prior.blake3==expected.blake3,"private source integrity");
  match fs::symlink_metadata(&target){Ok(_)=>{let got=digest_file(&target,expected.len).context("local destination conflict; no overwrite")?;ensure!(got.len==expected.len&&got.blake3==expected.blake3,"local destination conflict; no overwrite");return Ok(())},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}
  a.work_ok()?;ensure!(a.root(&a.binding,&a.repo_id,&a.repo),"managed repository authority changed");fs::hard_link(source,&target)?;let got=digest_file(&target,expected.len)?;ensure!(got.len==expected.len&&got.blake3==expected.blake3,"materialized file integrity");Ok(())
 }
#[path="managed_local_sync.rs"] mod managed_sync;
pub use managed_sync::SyncReport;
#[cfg(test)] #[path="managed_local_sync_tests.rs"] mod managed_sync_tests;
#[cfg(test)]
mod historical_content_key_availability_tests {
 use super::*;
 use crate::logical_object::{Manifest,ManifestCodec,ObjectRef};
 use crate::streaming_object::{StreamingObjectStore,prepare_stream,publish_stream,read_committed_stream};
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
   use crate::processor_policy::{Effective,Policy,ManagedWriteRecipe,Compression as PCompression};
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
   use crate::processor_policy::{Policy,Effective,Patch,Rule,Kind,Compression as PCompression,ManagedWriteRecipe,LocalProcessorPolicyStore};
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
   assert!(matches!(&m1.record.layout,crate::logical_object::Layout::CompatiblePair{actual_mode:2}));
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
   assert!(matches!(&m2.record.layout,crate::logical_object::Layout::CompatibleSingle));
   let old_read=read_committed_stream(&store,&b,path,1,k.read_content(),&k.manifest,limits(),stage.path())?;
   let new_read=read_committed_stream(&store,&b,path,2,k.read_content(),&k.manifest,limits(),stage.path())?;
   assert_eq!(fs::read(old_read.path())?,old_bytes);assert_eq!(fs::read(new_read.path())?.as_slice(),new_bytes);
   assert_eq!(store.meta.borrow()[&1],history);for (id,bytes) in objects{assert_eq!(store.obj.borrow()[&id],bytes);}
   Ok(())
 }
}
