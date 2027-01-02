//! Explicit new private root-only Data Pack manual entry. No automatic sync or
//! existing Managed profile adoption. Reuses the durable first-attach owner.
#[path="managed_packed_catalog_batch_cli.rs"] pub(crate) mod batch;
use super::*;
use cloudsync_formats::repository_key_codec::{DataPackKeySuite,PublicParameters};
use std::{cell::RefCell,os::windows::fs::{MetadataExt,OpenOptionsExt},sync::Arc};
use crate::managed_local_profile::{ManagedFamilyLease,ManagedFamilyPreflight};
const PROFILE_DOMAIN:&str="packed-data-explicit-profile-v1";
const PUBLIC:&str="packed-profile-public.json";
const SEALED:&str="packed-profile-sealed";
const STATE_LOCK:&str="packed-state.lock";
fn fresh_id()->Result<String>{let mut b=[0u8;32];getrandom::fill(&mut b).map_err(|e|anyhow::anyhow!("packed identity random unavailable: {e}"))?;ensure!(b!=[0;32],"packed identity unavailable");Ok(blake3::Hash::from_bytes(b).to_hex().to_string())}
fn master()->Result<zeroize::Zeroizing<String>>{let m=zeroize::Zeroizing::new(std::env::var("CLOUDSYNC_MANAGED_MASTER").map_err(|_|anyhow::anyhow!("managed shared master required"))?);std::env::remove_var("CLOUDSYNC_MANAGED_MASTER");ensure!(!m.is_empty()&&m.len()<=1024,"invalid shared master");Ok(m)}
fn disjoint(a:&Path,b:&Path)->bool{!a.starts_with(b)&&!b.starts_with(a)}
pub(super) fn resident(meta:&fs::Metadata)->bool {meta.is_file()&&meta.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0}
pub(super) struct ResidentSource{guard:cloudsync_base::upload_source::StableUploadSource,file:File}
impl ResidentSource{pub(super) fn verify(&self)->Result<()>{self.guard.verify_unchanged()?;Ok(())}}
impl std::ops::Deref for ResidentSource{type Target=File;fn deref(&self)->&File{&self.file}}
impl Read for &ResidentSource{fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{let n=(&self.file).read(out)?;if n==0&&!out.is_empty(){self.guard.verify_unchanged()?;}Ok(n)}}
impl Seek for &ResidentSource{fn seek(&mut self,pos:SeekFrom)->std::io::Result<u64>{self.guard.verify_unchanged()?;(&self.file).seek(pos)}}
impl Read for ResidentSource{fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{(&*self).read(out)}}
impl Seek for ResidentSource{fn seek(&mut self,pos:SeekFrom)->std::io::Result<u64>{(&*self).seek(pos)}}
pub(super) fn open_resident_source(path:&Path)->Result<ResidentSource>{
    // Do not take a write/delete-denying or exclusive source lock. Admission
    // defers busy or uncertain files, and the held shared version is rechecked
    // around every explicit source fence.
    ensure!(resident(&fs::symlink_metadata(path)?),"packed source is not resident");
    let before=security::identity(path,false)?;
    let guard=cloudsync_base::upload_source::StableUploadSource::open(path)?;let f=guard.open_reader()?;
    security::private_file_locked(&f)?;security::locked_path_matches(&f,path)?;
    ensure!(resident(&f.metadata()?)&&security::locked_id(&f)?==before,"packed source identity changed");guard.verify_unchanged()?;Ok(ResidentSource{guard,file:f})
}
pub(super) fn open_resident_source_for_layout(path:&Path)->Result<ResidentSource>{open_resident_source(path)}
fn valid_leaf(s:&str)->bool{valid_path(s)&&s.is_ascii()&&!s.contains('/')&&!s.contains('\\')&&!s.to_ascii_lowercase().starts_with(".cloudsync")&&!cloudsync_base::local_apply_contract::reserved(s)}
fn exact_selection(paths:&[String])->Result<()>{ensure!(paths.len()==2&&paths.iter().all(|s|valid_leaf(s))&&paths[0].to_ascii_lowercase()!=paths[1].to_ascii_lowercase(),"packed manual requires two distinct ordinary root leaf names");Ok(())}
fn workspace_current(root:&Path)->Result<()>{workspace_current_bound(root,None)}
fn workspace_current_bound(root:&Path,family:Option<&ManagedFamilyLease>)->Result<()>{
    if let Some(family)=family{family.verify_owner()?;ensure!(root==family.workspace().root,"pack workspace root differs from registered owner");}
    for e in fs::read_dir(root)?{let e=e?;let name=e.file_name();let s=name.to_str().context("packed workspace name unavailable")?;
      if family.is_some_and(|f|e.path()==f.workspace().work){family.unwrap().verify_owner()?;continue;}
      ensure!(!s.to_ascii_lowercase().starts_with(".cloudsync"),"existing sync workspace marker; explicit fresh workspace required");}
    Ok(())
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Public { schema:u32,repo_id:String,binding:Binding,parameters:PublicParameters }
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Profile { schema:u32,public:Public,public_file_id:String,state_id:String,state_lock_id:String,workspace_id:String,repository_id:String,workspace:PathBuf,state:PathBuf,repository:PathBuf,selected:Vec<(String,String)>,format:Format,encrypted:bool }
#[derive(Clone)]struct StatePin{public_id:String,public_hash:String,profile_id:String,profile_hash:String}
fn pinned(path:&Path)->Result<(String,String)>{let id=security::identity(path,false)?;let wire=read_held(path)?;ensure!(security::identity(path,false)?==id,"packed state file identity changed");Ok((id,hash(&wire)))}
struct CliAuthority { family:Option<Arc<ManagedFamilyLease>>,workspace:PathBuf,state:PathBuf,repository:PathBuf,binding:Binding,repo:String,selected:Vec<(String,String)>,
    workspace_lease:RootLease,state_lease:RootLease,repo_parent_lease:RootLease,lock:File,lock_id:String,pin:RefCell<Option<StatePin>> }
impl CliAuthority {
    fn new(family:Option<Arc<ManagedFamilyLease>>,workspace:PathBuf,state:PathBuf,repository:PathBuf,public:&Public,selected:Vec<(String,String)>,lock:File,lock_id:String)->Result<Self>{
        if let Some(f)=&family{f.verify_layout_scope(&workspace,&state,&repository)?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
        ensure!(disjoint(&workspace,&state)&&disjoint(&workspace,&repository)&&disjoint(&state,&repository),"packed roots overlap");
        exact_selection(&selected.iter().map(|v|v.0.clone()).collect::<Vec<_>>())?;
        ensure!(selected.iter().all(|v|digest(&v.1))&&selected[0].1!=selected[1].1,"packed logical IDs invalid");
        let workspace_lease=RootLease::open(&workspace)?;let state_lease=RootLease::open(&state)?;let repo_parent_lease=RootLease::open(repository.parent().context("packed repository parent")?)?;
        let this=Self{family,workspace,state,repository,binding:public.binding.clone(),repo:public.repo_id.clone(),selected,workspace_lease,state_lease,repo_parent_lease,lock,lock_id,pin:RefCell::new(None)};this.current()?;Ok(this)
    }
    fn current(&self)->Result<()> {self.workspace_lease.verify()?;self.state_lease.verify()?;self.repo_parent_lease.verify()?;if let Some(f)=&self.family{f.verify_layout_scope(&self.workspace,&self.state,&self.repository)?;}workspace_current_bound(&self.workspace,self.family.as_deref())?;security::private_file_locked(&self.lock)?;security::locked_path_matches(&self.lock,&self.state.join(STATE_LOCK))?;ensure!(security::locked_id(&self.lock)?==self.lock_id,"packed state lock changed");
        if let Some(pin)=self.pin.borrow().as_ref(){ensure!(pinned(&self.state.join(PUBLIC))?==(pin.public_id.clone(),pin.public_hash.clone())&&pinned(&self.state.join(SEALED))?==(pin.profile_id.clone(),pin.profile_hash.clone()),"packed authenticated profile changed");}Ok(())}
    fn set_pin(&self,profile:&Profile,public:&[u8],sealed:&[u8])->Result<()>{let (public_id,public_hash)=pinned(&self.state.join(PUBLIC))?;let(profile_id,profile_hash)=pinned(&self.state.join(SEALED))?;ensure!(public_id==profile.public_file_id&&public_hash==hash(public)&&profile_hash==hash(sealed)&&profile.public.binding==self.binding&&profile.public.repo_id==self.repo&&profile.workspace==self.workspace&&profile.state==self.state&&profile.repository==self.repository&&profile.selected==self.selected&&profile.state_lock_id==self.lock_id&&security::identity(&self.workspace,true)?==profile.workspace_id&&security::identity(&self.state,true)?==profile.state_id&&security::identity(&self.repository,true)?==profile.repository_id,"packed state/profile physical binding changed");*self.pin.borrow_mut()=Some(StatePin{public_id,public_hash,profile_id,profile_hash});self.current()}
}
impl Authority for CliAuthority {
    fn root(&self,b:&Binding,r:&str,p:&Path)->bool{b==&self.binding&&r==self.repo&&p==self.repository&&self.current().is_ok()}
    fn local_atomic(&self,p:&Path)->bool{p==self.repository&&self.current().is_ok()}
    fn all_packs(&self,b:&Binding)->bool{b==&self.binding&&self.current().is_ok()}
    fn fresh_packed_data_catalog(&self,b:&Binding,r:&str,p:&Path)->bool{self.root(b,r,p)}
    fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.binding&&self.selected.iter().any(|(p,i)|p==path&&i==id)&&self.current().is_ok()}
}
struct HeldSources<'a>{authority:&'a CliAuthority,files:RefCell<Vec<(String,String,PathBuf,ResidentSource)>>}
impl HeldSources<'_>{
    fn observe_data(&self)->Result<Vec<(SourceWitness,Vec<u8>)>>{self.authority.current()?;let mut result=Vec::new();for(logical,path,physical,f)in self.files.borrow_mut().iter_mut(){let id=security::locked_id(f)?;security::locked_path_matches(f,physical)?;let meta=f.metadata()?;let len=meta.len();ensure!(resident(&meta)&&len<=immutable_pack::MAX_RECORD as u64,"packed source not resident or too large");f.seek(SeekFrom::Start(0))?;let mut data=Vec::new();(&mut *f).take(len+1).read_to_end(&mut data)?;security::locked_path_matches(f,physical)?;ensure!(security::locked_id(f)?==id&&data.len() as u64==len&&f.metadata()?.len()==len&&resident(&f.metadata()?),"packed source identity changed");result.push((SourceWitness{logical_id:logical.clone(),path:path.clone(),physical_id:id,bytes:len,digest:hash(&data)},data));}self.authority.current()?;Ok(result)}
}
impl FreshSourceOwner for HeldSources<'_>{fn current_sources(&self)->Result<Option<Vec<SourceWitness>>>{Ok(Some(self.observe_data()?.into_iter().map(|(s,_)|s).collect()))}}
fn state_lock(state:&Path,create:bool)->Result<(File,String)>{let path=state.join(STATE_LOCK);if create{ensure!(fs::read_dir(state)?.next().is_none(),"fresh packed state must be empty");write_once(&path,LOCK_BYTES)?;}let mut f=security::existing_exclusive_lock(&path)?;security::private_file_locked(&f)?;let id=security::locked_id(&f)?;let mut marker=Vec::new();(&mut f).take(LOCK_BYTES.len() as u64+1).read_to_end(&mut marker)?;ensure!(marker==LOCK_BYTES,"packed state lock marker invalid");Ok((f,id))}
fn put_with_master(state:&Path,workspace:&Path,repository:&Path,paths:Vec<String>,format:Format,encrypted:bool,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    put_with_family(state,workspace,repository,paths,format,encrypted,execute,m,None)
}
fn put_with_family(state:&Path,workspace:&Path,repository:&Path,paths:Vec<String>,format:Format,encrypted:bool,execute:bool,m:&str,preflight:Option<ManagedFamilyPreflight>)->Result<serde_json::Value>{
    ensure!(execute,"explicit packed put execute required");exact_selection(&paths)?;
    let state=if preflight.is_some(){state.to_path_buf()}else{security::existing_dir(state)?};let workspace=security::existing_dir(workspace)?;let repository=security::new_path(repository)?;
    ensure!(disjoint(&workspace,&state)&&disjoint(&workspace,&repository)&&disjoint(&state,&repository),"packed profile roots overlap");
    let _workspace_lease=RootLease::open(&workspace)?;let _parent_lease=RootLease::open(repository.parent().context("repository parent")?)?;workspace_current(&workspace)?;
    // Check actual exact names and hold all source identities before any profile mutation.
    let mut selected=Vec::new();let mut files=Vec::new();let mut physical=BTreeSet::new();for path in paths{let p=workspace.join(&path);security::ordinary(&p,false)?;ensure!(resident(&fs::symlink_metadata(&p)?),"packed source must already be resident");ensure!(p.canonicalize()?.file_name()==Some(std::ffi::OsStr::new(&path)),"packed source exact spelling changed");let f=open_resident_source(&p)?;ensure!(resident(&f.metadata()?)&&f.metadata()?.len()<=immutable_pack::MAX_RECORD as u64&&physical.insert(security::locked_id(&f)?),"packed source exceeds bound or aliases");let id=fresh_id()?;selected.push((path.clone(),id.clone()));files.push((id,path,p,f));}
    let repo_id=fresh_id()?;let binding=Binding::new("managed-local-packed",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("packed binding"))?;let public=Public{schema:1,repo_id,binding,parameters:PublicParameters::generate(1)?};let key=CatalogKey::new(m,&public.parameters,&public.binding,&public.repo_id)?;
    let family=match preflight{Some(preflight)=>{
      let family=Arc::new(preflight.open()?);ensure!(family.create_layout()?==state,"packed managed layout differs");Some(family)
    },None=>{ensure!(cfg!(test),"registered CloudSync family route required");None}};
    let _state_lease=RootLease::open(&state)?;let(lock,lock_id)=state_lock(&state,true)?;
    let a=CliAuthority::new(family,workspace,state,repository,&public,selected,lock,lock_id)?;let sources=HeldSources{authority:&a,files:RefCell::new(files)};
    let session=FreshPackedCatalog::initialize(&a.repository,public.binding.clone(),&public.repo_id,&a,&key,true)?;
    let public_wire=serde_json::to_vec(&public)?;write_once(&a.state.join(PUBLIC),&public_wire)?;
    let profile=Profile{schema:1,public,public_file_id:security::identity(&a.state.join(PUBLIC),false)?,state_id:security::identity(&a.state,true)?,state_lock_id:a.lock_id.clone(),workspace_id:security::identity(&a.workspace,true)?,repository_id:security::identity(&a.repository,true)?,workspace:a.workspace.clone(),state:a.state.clone(),repository:a.repository.clone(),selected:a.selected.clone(),format,encrypted};
    let sealed=key.seal(PROFILE_DOMAIN,"first",&profile)?;write_once(&a.state.join(SEALED),&sealed)?;a.set_pin(&profile,&public_wire,&sealed)?;
    let codec=DataPackKeySuite::new(m,&profile.public.parameters,&profile.public.binding,profile.encrypted)?;let b=session.base.pack_binding()?;let observations=sources.observe_data()?;let mut records=Vec::new();for(s,bytes)in &observations{records.push(immutable_pack::prepare_scoped(s.logical_id.clone(),s.digest.clone(),1,1,b.clone(),hash(b"packed explicit root"),Placement{parent_id:hash(b"packed explicit outside"),temperature:1},Domain::Data,format,encrypted,encrypted.then_some(1),bytes,&codec)?);}
    let (stages,entries)=PackBuilder::new(a.repository.join("stage"),immutable_pack::DEFAULT_DATA_TARGET)?.build(Domain::Data,&records,GroupMode::Directory,&codec)?;
    ensure!(stages.len()==1&&entries.len()==2&&entries.iter().all(|e|e.pack_id==stages[0].info().id),"selected two records do not fit one Data pack; inspect retained profile, no catalog mutation");
    let proposal=fresh_id()?;
    #[cfg(test)] let status=session.attach_first(&sources,&codec,&proposal,&stages,entries,true,0)?;
    #[cfg(not(test))] let status=session.attach_first(&sources,&codec,&proposal,&stages,entries,true)?;
    let mut result=serde_json::json!({"schema":1,"mode":"managed_packed_data","status":"held_retained_state","actual_data_pack":false,"files":0,"pack_count":0,"automatic_sync":false,"ordinary_catalog_activated":false});
    if status==FirstStatus::VerifiedBaseline{
        // Bind historical success to actual reopened authenticated catalog and baseline.
        // Never emit synthetic source/candidate IDs as a committed receipt.
        let receipt=(||->Result<serde_json::Value>{let(cat,ch)=session.read_catalog()?;let(_,bh)=session.baseline(&cat,&ch)?;
            let mut rows=Vec::new();for(path,id)in &a.selected{let anchor=cat.anchors.get(id).context("packed receipt target absent")?;ensure!(anchor.origin_path==*path,"packed receipt path changed");rows.push(serde_json::json!({"path":path,"logical_id":id,"bytes":anchor.entry.identity.plain_len,"logical_digest":anchor.entry.identity.plain_digest}));}
            let first=cat.anchors.values().next().context("packed receipt empty")?;ensure!(cat.anchors.values().all(|anchor|anchor.pack==first.pack&&anchor.sealed_manifest_digest==first.sealed_manifest_digest&&anchor.pack_manifest_generation==first.pack_manifest_generation),"packed receipt not one exact pack");
            Ok(serde_json::json!({"repository_id":cat.repo_id,"catalog_generation":cat.generation,"catalog_seal_digest":ch,"baseline_seal_digest":bh,"pack_id":first.pack.id,"pack_manifest_generation":first.pack_manifest_generation,"sealed_manifest_digest":first.sealed_manifest_digest,"selected":rows}))})();
        if let Ok(receipt)=receipt{result["status"]=serde_json::json!("committed_baseline_observed");result["actual_data_pack"]=serde_json::json!(true);result["files"]=serde_json::json!(2);result["pack_count"]=serde_json::json!(1);result["verified"]=receipt;}
    }
    Ok(result)
}
fn read_with_master(state:&Path,path:&str,output:&Path,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    read_with_family(state,path,output,execute,m,None)
}
fn read_with_family(state:&Path,path:&str,output:&Path,execute:bool,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    ensure!(execute&&valid_leaf(path),"explicit packed read execute/path required");let state=security::existing_dir(state)?;let _lease=RootLease::open(&state)?;let (lock,lock_id)=state_lock(&state,false)?;
    let public_wire=read_held(&state.join(PUBLIC))?;let public:Public=serde_json::from_slice(&public_wire)?;ensure!(public.schema==1&&digest(&public.repo_id)&&public.parameters.key_version==1,"packed public profile invalid");let key=CatalogKey::new(m,&public.parameters,&public.binding,&public.repo_id)?;
    let sealed=read_held(&state.join(SEALED))?;let profile:Profile=key.open(PROFILE_DOMAIN,"first",&sealed)?;ensure!(profile.schema==1&&profile.public==public&&profile.state==state,"packed authenticated profile mismatch");
    let a=CliAuthority::new(family,profile.workspace.clone(),state,profile.repository.clone(),&public,profile.selected.clone(),lock,lock_id)?;a.set_pin(&profile,&public_wire,&sealed)?;
    let session=FreshPackedCatalog::open(&a.repository,public.binding.clone(),&public.repo_id,&a,&key)?;
    let id=a.selected.iter().find(|(p,_)|p==path).context("packed read outside selection")?.1.clone();let selected=SelectedOwner{session:&session,path:path.to_owned(),id:id.clone()};
    let output=security::new_path(output)?;ensure!([&a.workspace,&a.state,&a.repository].iter().all(|root|disjoint(root,&output)),"packed output overlaps profile");let output_parent=RootLease::open(output.parent().context("packed output parent")?)?;
    let expected=selected.current_selected()?.context("packed selected owner unavailable")?;let codec=DataPackKeySuite::new(m,&public.parameters,&public.binding,profile.encrypted)?;let bytes=read_selected_packed_data(&selected,&session.base,&codec,&public.repo_id,&session.base.pack_binding()?,1,path,&id)?;output_parent.verify()?;a.current()?;absent(&output)?;
    let mut f=security::open_move_locked(&output,true)?;security::private_file_locked(&f)?;let physical=security::locked_id(&f)?;f.write_all(&bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;let mut got=Vec::new();(&mut f).take(bytes.len() as u64+1).read_to_end(&mut got)?;security::locked_path_matches(&f,&output)?;ensure!(got==bytes&&security::locked_id(&f)?==physical,"packed output readback uncertain");output_parent.verify()?;a.current()?;ensure!(selected.current_selected()?.as_ref()==Some(&expected),"packed selected owner changed after output; inspect, do not replay");
    Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data","status":"verified_readback","repository_id":public.repo_id,"catalog_generation":expected.catalog_generation,"catalog_seal_digest":expected.catalog_seal_digest,"baseline_seal_digest":expected.baseline_seal_digest,"pack_id":expected.anchor.pack.id,"pack_manifest_generation":expected.anchor.pack_manifest_generation,"sealed_manifest_digest":expected.anchor.sealed_manifest_digest,"path":path,"logical_id":id,"bytes":bytes.len(),"logical_digest":hash(&bytes),"output":output,"output_file_id":physical,"automatic_sync":false,"ordinary_catalog_activated":false}))
}
pub(crate) fn cli_put_first(state:&Path,workspace:&Path,repository:&Path,paths:Vec<String>,format:Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{ensure!(execute,"explicit packed put execute required");let m=master()?;put_with_master(state,workspace,repository,paths,format,encrypted,execute,&m)}
pub(crate) fn cli_read_first(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(execute,"explicit packed read execute required");let m=master()?;read_with_master(state,path,output,execute,&m)}

pub(crate) fn cli_put_registered(preflight:ManagedFamilyPreflight,paths:Vec<String>,format:Format,encrypted:bool,execute:bool)->Result<serde_json::Value>{
    preflight.require_selected_creation()?;ensure!(execute,"explicit packed put execute required");let m=master()?;
    let state=preflight.state().join("managed-layout");let workspace=preflight.root().to_path_buf();let repo=preflight.repository().to_path_buf();
    put_with_family(&state,&workspace,&repo,paths,format,encrypted,execute,&m,Some(preflight))
}
pub(crate) fn cli_read_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;let state=family.existing_layout()?;let m=master()?;
    read_with_family(&state,path,output,execute,&m,Some(Arc::new(family)))
}
#[cfg(test)]
#[test]
fn explicit_manual_packed_profile_two_fresh_files_and_independent_readback()->Result<()> {
    let owned=tempfile::Builder::new().prefix("dot-packed-manual-").tempdir()?.keep().canonicalize()?;
    let workspace=owned.join("work");let state=owned.join("state");let repo_parent=owned.join("repo-parent");let output=owned.join("output");
    for p in [&workspace,&state,&repo_parent,&output]{security::create_private(p)?;}
    let one=vec![b'A';4096];let two=b"other fresh file";let excluded=b"untouched";
    write_once(&workspace.join("one.bin"),&one)?;write_once(&workspace.join("two.bin"),two)?;write_once(&workspace.join("excluded.bin"),excluded)?;
    let repo=repo_parent.join("pack");let paths=vec!["one.bin".to_owned(),"two.bin".to_owned()];let master="synthetic manual packed fixture";
    assert!(put_with_master(&state,&workspace,&repo,paths.clone(),Format::Gzip,true,false,master).is_err());assert!(fs::read_dir(&state)?.next().is_none());assert!(absent(&repo).is_ok());
    assert!(put_with_master(&state,&workspace,&repo,vec!["one.bin".into(),"ONE.BIN".into()],Format::Gzip,true,true,master).is_err());assert!(fs::read_dir(&state)?.next().is_none());
    let result=put_with_master(&state,&workspace,&repo,paths.clone(),Format::Gzip,true,true,master)?;
    assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["files"],2);assert_eq!(result["pack_count"],1);assert_eq!(result["verified"]["selected"].as_array().unwrap().len(),2);assert_eq!(result["verified"]["catalog_generation"],1);
    assert!(put_with_master(&state,&workspace,&repo,paths,Format::Gzip,true,true,master).is_err());
    let dst=output.join("one.bin");assert!(read_with_master(&state,"excluded.bin",&dst,true,master).is_err());assert!(absent(&dst).is_ok());
    assert!(read_with_master(&state,"one.bin",&dst,true,"wrong synthetic master").is_err());assert!(absent(&dst).is_ok());
    let read=read_with_master(&state,"one.bin",&dst,true,master)?;assert_eq!(read["status"],"verified_readback");for field in ["repository_id","catalog_generation","catalog_seal_digest","baseline_seal_digest","pack_id","pack_manifest_generation","sealed_manifest_digest"]{assert_eq!(read[field],result["verified"][field]);}assert_eq!(read["logical_id"],result["verified"]["selected"][0]["logical_id"]);assert_eq!(fs::read(&dst)?,one);
    assert!(read_with_master(&state,"one.bin",&dst,true,master).is_err());assert_eq!(fs::read(&dst)?,one);assert_eq!(fs::read(workspace.join("excluded.bin"))?,excluded);
    Ok(())
}


/// Actual current manual2 layout, not a config-only or cold-read badge. No
/// native publication caller and no ordinary profile is accepted.
#[doc(hidden)] pub fn with_current_manual_layout<T>(state:&Path,path:&str,m:&str,use_proof:impl FnOnce(&layout::CurrentPackedLayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    ensure!(valid_leaf(path),"packed manual layout path invalid");let state=security::existing_dir(state)?;let _lease=RootLease::open(&state)?;let(lock,lock_id)=state_lock(&state,false)?;
    let public_wire=read_held(&state.join(PUBLIC))?;let public:Public=serde_json::from_slice(&public_wire)?;ensure!(public.schema==1&&digest(&public.repo_id)&&public.parameters.key_version==1,"packed manual layout public profile invalid");let key=CatalogKey::new(m,&public.parameters,&public.binding,&public.repo_id)?;
    let sealed=read_held(&state.join(SEALED))?;let profile:Profile=key.open(PROFILE_DOMAIN,"first",&sealed)?;ensure!(profile.schema==1&&profile.public==public&&profile.state==state,"packed manual layout profile mismatch");
    let a=CliAuthority::new(None,profile.workspace.clone(),state,profile.repository.clone(),&public,profile.selected.clone(),lock,lock_id)?;a.set_pin(&profile,&public_wire,&sealed)?;
    let session=FreshPackedCatalog::open(&a.repository,public.binding.clone(),&public.repo_id,&a,&key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed manual layout successor unresolved");
    let(cat,ch)=session.read_catalog()?;let(ack,_)=session.baseline(&cat,&ch)?;let id=a.selected.iter().find(|(p,_)|p==path).context("packed manual layout path not selected")?.1.clone();let source=ack.sources.iter().find(|s|s.path==path&&s.logical_id==id).context("packed manual layout source absent")?;
    let selected=SelectedOwner{session:&session,path:path.to_owned(),id};let anchors=cat.anchors.into_values().collect::<Vec<_>>();
    let codec=DataPackKeySuite::new(m,&public.parameters,&public.binding,profile.encrypted)?;layout::with_proof(&session,&selected,&codec,&a.workspace,&profile.workspace_id,&hash(&sealed),source,&anchors,use_proof)
}


#[cfg(test)]
#[test]
fn actual_manual_packed_layout_requires_current_resident_source_and_sibling_aggregate()->Result<()>{
    let root=tempfile::Builder::new().prefix("packed-layout-").tempdir()?.keep().canonicalize()?;let w=root.join("w");let state=root.join("s");let parent=root.join("p");let out=root.join("o");for p in [&w,&state,&parent,&out]{security::create_private(p)?;}
    let original=vec![42u8;8192];let source=w.join("a.bin");write_once(&source,&original)?;write_once(&w.join("b.bin"),b"neighbor")?;write_once(&w.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("r");let master="synthetic packed layout";let first=put_with_master(&state,&w,&repo,vec!["a.bin".into(),"b.bin".into()],Format::Gzip,true,true,master)?;ensure!(first["status"]=="committed_baseline_observed","packed layout fixture failed");
    let physical=security::identity(&source,false)?;with_current_manual_layout(&state,"a.bin",master,|proof,recheck|{assert!(proof.actual_pack());assert_eq!(proof.pack_members(),2);assert_eq!(proof.catalog_generation(),1);assert_eq!(proof.pack_manifest_generation(),1);assert_eq!(proof.source_file_id(),physical);assert_eq!(proof.source_digest(),hash(&original));assert_eq!(proof.source_bytes(),original.len() as u64);assert_eq!(proof.pack_id(),first["verified"]["pack_id"].as_str().unwrap());assert_eq!(proof.sealed_manifest_digest(),first["verified"]["sealed_manifest_digest"].as_str().unwrap());assert_eq!(proof.catalog_seal_digest(),first["verified"]["catalog_seal_digest"].as_str().unwrap());assert_eq!(proof.baseline_seal_digest(),first["verified"]["baseline_seal_digest"].as_str().unwrap());assert!(proof.stored_range().1>0);recheck()})?;
    assert!(with_current_manual_layout(&state,"excluded.bin",master,|_,_|Ok(())).is_err());assert!(with_current_manual_layout(&state,"a.bin","wrong synthetic master",|_,_|Ok(())).is_err());
    let mut changed=fs::OpenOptions::new().write(true).open(&source)?;changed.write_all(&[0x77])?;changed.sync_all()?;drop(changed);assert_eq!(security::identity(&source,false)?,physical);assert_eq!(fs::metadata(&source)?.len(),original.len() as u64);
    assert!(with_current_manual_layout(&state,"a.bin",master,|_,_|Ok(())).is_err());fs::remove_file(&source)?;assert!(with_current_manual_layout(&state,"a.bin",master,|_,_|Ok(())).is_err());
    let read=read_with_master(&state,"a.bin",&out.join("cold.bin"),true,master)?;assert_eq!(read["status"],"verified_readback");assert_eq!(fs::read(out.join("cold.bin"))?,original);Ok(())
}
