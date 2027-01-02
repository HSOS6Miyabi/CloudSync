//! Explicit fresh, single selected file V4 profile. No ordinary workspace
//! adoption, automatic sync, migration, CF registration or badge publication.
//! All mutations require explicit execute, local private NTFS and a sealed
//! profile pinned to its physical roots. First partial state is retained.
use super::*;
use cloudsync_formats::large_file_streaming_chunk::{ExternalChunkFormat,LargeSplitConfig};
use wps365_sdk::transform::{CompressModeV2,RcloneCrypt};
use zeroize::Zeroizing;
use crate::managed_local_profile::{ManagedFamilyLease,ManagedFamilyPreflight};
use std::sync::Arc;
const PUBLIC:&str="v4-public.json";
const PROFILE:&str="v4-profile.sealed";
const JOURNAL:&str="journal";
const SCRATCH:&str="scratch";
const PROFILE_DOMAIN:&str="managed-v4-first-profile";
const REVISION:u64=1;
#[path="managed_streaming_catalog_v4_watch.rs"] pub(in super::super) mod watch;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct PublicV4{version:u32,binding:Binding,repo_id:String,parameters:PublicParameters}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ProfileV4{version:u32,public:PublicV4,public_id:String,workspace:PathBuf,workspace_id:String,
    state:PathBuf,state_id:String,repository:PathBuf,repository_id:String,journal_id:String,scratch_id:String,
    selected:String,logical_id:String,route:StreamingRouteV4,transform:CombinedTransformSpec,content_key_tag:Option<String>}
fn path_allowed(path:&str)->bool{
    valid_path(path)&&path.is_ascii()&&!path.contains('/')&&path.len()<=64&&!cloudsync_base::local_apply_contract::reserved(path)&&
        !path.to_ascii_lowercase().starts_with(".cloudsync")
}
fn disjoint(paths:&[&Path])->Result<()>{
    for(i,a)in paths.iter().enumerate(){for b in paths.iter().skip(i+1){ensure!(!a.starts_with(b)&&!b.starts_with(a),"V4 roots overlap");}}Ok(())
}
fn fresh_id()->Result<String>{let mut bytes=[0u8;32];getrandom::fill(&mut bytes).map_err(|e|anyhow::anyhow!("V4 repo random: {e}"))?;
    let id=blake3::Hash::from_bytes(bytes).to_hex().to_string();ensure!(id.bytes().any(|b|b!=b'0'),"V4 empty repo ID");Ok(id)}
fn logical_id(public:&PublicV4,path:&str)->String{hash(format!("CS/V4/first-selected/{}/{path}",public.repo_id).as_bytes())}
fn check_path_budget(state:&Path,repo:&Path,workspace:&Path,path:&str)->Result<()>{
    v4_first_path_budget(workspace,repo,&state.join(JOURNAL),&state.join(SCRATCH),path)?;
    v4_path_budget(&state.join(PUBLIC))?;v4_path_budget(&state.join(PROFILE))
}
fn master()->Result<Zeroizing<String>>{
    let value=Zeroizing::new(std::env::var("CLOUDSYNC_MANAGED_MASTER").map_err(|_|anyhow::anyhow!("V4 managed master required"))?);
    std::env::remove_var("CLOUDSYNC_MANAGED_MASTER");
    ensure!(!value.is_empty()&&value.len()<=1024,"V4 managed master shape");Ok(value)
}
struct ContentSecret{password:Zeroizing<String>,salt:Option<Zeroizing<String>>,crypt:RcloneCrypt,old_mark:bool}
impl ContentSecret{
    fn load(enabled:bool)->Result<Option<Self>>{
        if !enabled{return Ok(None)}
        let password=Zeroizing::new(std::env::var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD")
            .map_err(|_|anyhow::anyhow!("V4 explicit content password required"))?);
        std::env::remove_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD");
        let salt=std::env::var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT").ok().map(Zeroizing::new);
        std::env::remove_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT");
        ensure!(!password.is_empty()&&password.len()<=1024&&salt.as_ref().is_none_or(|s|s.len()<=1024),"V4 content secret shape");
        let crypt=RcloneCrypt::new_with_internal_digest_key(&password,salt.as_ref().map(|s|s.as_str()))?;
        Ok(Some(Self{password,salt,crypt,old_mark:false}))
    }
    /// For reading only: also a workspace whose profile has the key mark of an older
    /// build. The mark refuses another key, and no output is published before the key
    /// has authenticated and decrypted the stored content to its signed BLAKE3.
    fn load_to_read(p:&ProfileV4)->Result<Option<Self>>{
        let mut secret=Self::load(p.transform.encrypt)?;
        if let Some(s)=&mut secret{s.old_mark=p.content_key_tag.as_deref().is_some_and(ContentKeyMaterial::is_old_mark);}
        Ok(secret)
    }
    fn material(&self)->Result<ContentKeyMaterial<'_>>{
        if self.old_mark{return Ok(ContentKeyMaterial::with_old_mark(1,&self.crypt,&self.password,self.salt.as_ref().map(|s|s.as_str())))}
        ContentKeyMaterial::new(1,&self.crypt)
    }
}
struct Owner{
    family:Option<Arc<ManagedFamilyLease>>,
    public:PublicV4,workspace:PathBuf,state:PathBuf,repository:PathBuf,selected:String,logical_id:String,
    workspace_id:String,state_id:String,workspace_lease:RootLease,state_lease:RootLease,
    public_blob:Blob,profile:Option<(ProfileV4,Blob)>,allow_init:bool,
}
impl Owner{
    fn current(&self)->Result<()>{
        if let Some(family)=&self.family{family.verify_layout_scope(&self.workspace,&self.state,&self.repository)?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
        self.workspace_lease.verify()?;self.state_lease.verify()?;self.public_blob.check(&self.state_lease)?;
        ensure!(security::identity(&self.workspace,true)?==self.workspace_id&&security::identity(&self.state,true)?==self.state_id,
            "V4 owner root changed");
        absent(&self.workspace.join(".cloudsync-managed-state"))?;
        for legacy in ["ordinary-pair.sqlite","pair.lock","profile.json","managed-profile-public.json","repository.json"]{
            absent(&self.workspace.join(legacy))?;
        }
        if let Some((p,blob))=&self.profile{
            blob.check(&self.state_lease)?;
            ensure!(p.version==4&&p.public==self.public&&p.public_id==self.public_blob.id&&p.workspace==self.workspace&&
                p.workspace_id==self.workspace_id&&p.state==self.state&&p.state_id==self.state_id&&p.repository==self.repository&&
                p.repository_id==security::identity(&self.repository,true)?&&p.selected==self.selected&&p.logical_id==self.logical_id&&
                p.journal_id==security::identity(&self.state.join(JOURNAL),true)?&&p.scratch_id==security::identity(&self.state.join(SCRATCH),true)?,
                "V4 authenticated profile scope changed");
            exact_profile_state_names(&self.state)?;
        }else{ensure!(self.allow_init,"V4 owner has no authenticated profile");}
        Ok(())
    }
}
impl Authority for Owner{
    fn root(&self,b:&Binding,id:&str,path:&Path)->bool{
        b==&self.public.binding&&id==self.public.repo_id&&path==self.repository&&self.current().is_ok()&&
        (if self.allow_init&&absent(path).is_ok(){security::local_ntfs(path).is_ok()}else{security::private_dir(path).is_ok()})
    }
    fn local_atomic(&self,path:&Path)->bool{path==self.repository&&security::local_ntfs(path).is_ok()}
    fn create_repository_root(&self,path:&Path)->Result<()>{ensure!(self.allow_init&&path==self.repository,"V4 root creation denied");self.current()?;absent(path)?;security::create_private(path)}
    fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.public.binding&&id==self.logical_id&&path==self.selected&&path_allowed(path)&&self.current().is_ok()}
    fn catalog(&self,b:&Binding)->bool{b==&self.public.binding&&self.current().is_ok()}
}
// Additive opt-in marker only; no legacy file, schema or profile migration.
// Read-only opens accept the ordinary marker's name, but all mutations must
// independently enforce its authenticated fixed profile admission.
const WATCH_ADMISSION:&str="watch-control-admission.v1";
fn exact_profile_state_names(state:&Path)->Result<()>{
    let marker=state.join(WATCH_ADMISSION);
    match fs::symlink_metadata(&marker){
        Ok(_)=>{security::ordinary(&marker,false)?;exact_names(state,&[PUBLIC,PROFILE,JOURNAL,SCRATCH,WATCH_ADMISSION])},
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>exact_names(state,&[PUBLIC,PROFILE,JOURNAL,SCRATCH]),
        Err(e)=>Err(e.into()),
    }
}
fn open_owner(state:&Path,secret:&str)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    ensure!(cfg!(test),"registered CloudSync family route required");open_owner_with_family(state,secret,None)
}
fn open_owner_registered(family:Arc<ManagedFamilyLease>,secret:&str)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    let state=family.existing_layout()?;open_owner_with_family(&state,secret,Some(family))
}
fn open_owner_with_family(state:&Path,secret:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    if let Some(family)=&family{family.verify_layout_scope(&family.workspace().root,state,family.repository())?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
    let state=security::existing_dir(state)?;let state_lease=RootLease::open(&state)?;
    exact_profile_state_names(&state)?;
    let(public_blob,bytes)=Blob::open(state.join(PUBLIC),&state_lease,8192)?;
    let public:PublicV4=serde_json::from_slice(&bytes)?;
    ensure!(public.version==4&&opaque(&public.repo_id)&&public.parameters.scheme==1&&public.parameters.key_version==1&&
        public.parameters.salt!=[0;32]&&public.binding==Binding::new("managed-local-v4",&public.repo_id,&public.repo_id)
            .map_err(|_|anyhow::anyhow!("V4 binding"))?,"V4 public identity");
    let key=CatalogKey::new(secret,&public.parameters,&public.binding,&public.repo_id)?;
    let codec=LargeChunkManifestCodecV4::new(secret,&public.parameters,&public.binding,&public.repo_id)?;
    let owner=finish_open_owner(state,state_lease,public_blob,public,&key,family)?;
    Ok((owner,key,codec))
}
// Controlled watcher reopens ordinary held profile handles at poll/control
// boundaries without deriving unchanged keys every tick. Raw public identity
// and exact authenticated profile are pinned by its original owner first.
fn reopen_owner_pinned(state:&Path,key:&CatalogKey,public_expected:&PublicV4,public_id:&str,public_digest:&str)->Result<Owner>{
    ensure!(cfg!(test),"registered CloudSync family route required");reopen_owner_pinned_with_family(state,key,public_expected,public_id,public_digest,None)
}
fn reopen_owner_pinned_with_family(state:&Path,key:&CatalogKey,public_expected:&PublicV4,public_id:&str,public_digest:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<Owner>{
    if let Some(family)=&family{family.verify_layout_scope(&family.workspace().root,state,family.repository())?;}else{ensure!(cfg!(test),"registered CloudSync family route required");}
    let state=security::existing_dir(state)?;let state_lease=RootLease::open(&state)?;
    exact_profile_state_names(&state)?;
    let(public_blob,bytes)=Blob::open(state.join(PUBLIC),&state_lease,8192)?;
    let public:PublicV4=serde_json::from_slice(&bytes)?;
    ensure!(&public==public_expected&&public_blob.id==public_id&&public_blob.digest==public_digest&&
        key.binding==public.binding&&key.repo_id==public.repo_id,"V4 controlled watch pinned public identity changed");
    finish_open_owner(state,state_lease,public_blob,public,key,family)
}
fn finish_open_owner(state:PathBuf,state_lease:RootLease,public_blob:Blob,public:PublicV4,key:&CatalogKey,family:Option<Arc<ManagedFamilyLease>>)->Result<Owner>{
    let(blob,wire)=Blob::open(state.join(PROFILE),&state_lease,META_CAP)?;
    let profile:ProfileV4=key.open(PROFILE_DOMAIN,&public.repo_id,&wire)?;
    ensure!(profile.version==4&&profile.public==public&&profile.state==state&&path_allowed(&profile.selected)&&
        profile.logical_id==logical_id(&public,&profile.selected),"V4 authenticated profile shape");
    let split=profile.route.explicit()?;profile.transform.clone().validate()?;
    ensure!(matches!(split.part_bytes,4194304|8388608)&&split.threshold_bytes==split.part_bytes&&
        split.format==ExternalChunkFormat::rclone_default(None)&&profile.transform.compression_level==6&&
        profile.transform.key_version==profile.transform.encrypt.then_some(1)&&
        profile.content_key_tag.as_deref().is_some_and(ContentKeyMaterial::is_stored_tag)==profile.transform.encrypt&&
        (profile.transform.encrypt||profile.content_key_tag.is_none()),"V4 fixed first profile recipe changed");
    disjoint(&[&profile.workspace,&state,&profile.repository])?;
    check_path_budget(&state,&profile.repository,&profile.workspace,&profile.selected)?;
    if let Some(family)=&family{family.verify_layout_scope(&profile.workspace,&state,&profile.repository)?;}
    let workspace_lease=RootLease::open(&profile.workspace)?;
    let owner=Owner{family,public,workspace:profile.workspace.clone(),state,repository:profile.repository.clone(),selected:profile.selected.clone(),
        logical_id:profile.logical_id.clone(),workspace_id:profile.workspace_id.clone(),state_id:profile.state_id.clone(),
        workspace_lease,state_lease,public_blob,profile:Some((profile,blob)),allow_init:false};
    owner.current()?;Ok(owner)
}
pub(crate) fn init(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    ensure!(execute&&path_allowed(selected)&&matches!(part,4194304|8388608),"V4 explicit first profile selection/part required");
    let secret=master()?;let content=ContentSecret::load(encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    init_owned(state,workspace,repository,selected,compression,encrypt,part,execute,&secret,material.as_ref())
}
fn init_owned(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool,
    secret:&str,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    Ok(init_owned_inner(state,workspace,repository,selected,compression,encrypt,part,execute,secret,material,None)?.0)
}
pub(crate) fn init_registered(preflight:ManagedFamilyPreflight,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{
    let secret=master()?;let content=ContentSecret::load(encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    Ok(init_registered_owner(preflight,selected,compression,encrypt,part,execute,&secret,material.as_ref())?.0)
}
fn init_registered_owner(preflight:ManagedFamilyPreflight,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool,secret:&str,material:Option<&ContentKeyMaterial<'_>>)->Result<(serde_json::Value,Arc<ManagedFamilyLease>)>{
    preflight.require_selected_creation()?;
    let state=preflight.state().join("managed-layout");let workspace=preflight.root().to_path_buf();let repository=preflight.repository().to_path_buf();
    let (value,family)=init_owned_inner(&state,&workspace,&repository,selected,compression,encrypt,part,execute,secret,material,Some(preflight))?;
    Ok((value,family.context("V4 registered owner missing")?))
}
fn init_owned_inner(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool,
    secret:&str,material:Option<&ContentKeyMaterial<'_>>,preflight:Option<ManagedFamilyPreflight>)->Result<(serde_json::Value,Option<Arc<ManagedFamilyLease>>)>{
    ensure!(execute&&path_allowed(selected)&&matches!(part,4194304|8388608)&&encrypt==material.is_some(),"V4 explicit first profile selection/part required");
    let compression=match compression{"off"=>CompressModeV2::Off,"gzip"=>CompressModeV2::Gzip,"zstd"=>CompressModeV2::Zstd,_=>anyhow::bail!("V4 compression choice")};
    let transform=CombinedTransformSpec::combined(compression,6,encrypt,encrypt.then_some(1));transform.clone().validate()?;
    let route=StreamingRouteV4::FreshLocalStreaming{split:LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),threshold_bytes:part,part_bytes:part}};
    let state=if preflight.is_some(){state.to_path_buf()}else{security::existing_dir(state)?};let workspace=security::existing_dir(workspace)?;let repository=security::new_path(repository)?;
    disjoint(&[&workspace,&state,&repository])?;check_path_budget(&state,&repository,&workspace,selected)?;
    let workspace_lease=RootLease::open(&workspace)?;
    if preflight.is_none(){exact_names(&state,&[])?;}absent(&workspace.join(".cloudsync-managed-state"))?;
    for legacy in ["ordinary-pair.sqlite","pair.lock","profile.json","managed-profile-public.json","repository.json"]{
        absent(&workspace.join(legacy))?;
    }
    let selected_file=workspace.join(selected);v4_resident_metadata(&security::ordinary(&selected_file,false)?)?;
    let repo_id=fresh_id()?;
    let binding=Binding::new("managed-local-v4",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("V4 binding"))?;
    let public=PublicV4{version:4,binding,repo_id,parameters:PublicParameters::generate(1)?};
    let key=CatalogKey::new(secret,&public.parameters,&public.binding,&public.repo_id)?;
    let family=match preflight{Some(preflight)=>{
        let family=Arc::new(preflight.open()?);
        ensure!(family.create_layout()?==state,"V4 new layout differs");
        family.verify_layout_scope(&workspace,&state,&repository)?;Some(family)
    },None=>{ensure!(cfg!(test),"registered CloudSync family route required");None}};
    let state_lease=RootLease::open(&state)?;exact_names(&state,&[])?;
    // First create is retained even if later initialization fails; no existing
    // state or repository is reused or erased on retry.
    let public_blob=Blob::create(state.join(PUBLIC),&state_lease,&serde_json::to_vec(&public)?)?;
    let workspace_id=security::identity(&workspace,true)?;let state_id=security::identity(&state,true)?;
    let logical_id=logical_id(&public,selected);
    let owner=Owner{family:family.clone(),public:public.clone(),workspace,state,repository,selected:selected.to_owned(),logical_id,
        workspace_id,state_id,workspace_lease,state_lease,public_blob,profile:None,allow_init:true};
    owner.current()?;
    security::create_private(&owner.state.join(JOURNAL))?;security::create_private(&owner.state.join(SCRATCH))?;
    let store=FirstStore::initialize(&owner.repository,public.binding.clone(),&public.repo_id,&owner,&route,REVISION)?;
    let profile=ProfileV4{version:4,public:public.clone(),public_id:owner.public_blob.id.clone(),workspace:owner.workspace.clone(),
        workspace_id:owner.workspace_id.clone(),state:owner.state.clone(),state_id:owner.state_id.clone(),repository:owner.repository.clone(),
        repository_id:store.root_id.clone(),journal_id:security::identity(&owner.state.join(JOURNAL),true)?,
        scratch_id:security::identity(&owner.state.join(SCRATCH),true)?,selected:owner.selected.clone(),logical_id:owner.logical_id.clone(),
        route,transform,content_key_tag:material.as_ref().map(|m|m.key_tag().to_owned())};
    let mut blob=Blob::create(owner.state.join(PROFILE),&owner.state_lease,&key.seal(PROFILE_DOMAIN,&public.repo_id,&profile)?)?;
    ensure!(key.open::<ProfileV4>(PROFILE_DOMAIN,&public.repo_id,&blob.read(&owner.state_lease)?)?==profile,"V4 initialized profile readback");
    store.guard()?;exact_names(&owner.state,&[PUBLIC,PROFILE,JOURNAL,SCRATCH])?;
    Ok((serde_json::json!({"mode":"managed_streaming_v4","status":"fresh_initialized","generation":0,"selection_revision":REVISION,
        "automatic_sync":false,"baseline_observed":false,"explorer_badge_published":false}),family))
}
fn material_matches(p:&ProfileV4,material:Option<&ContentKeyMaterial<'_>>)->Result<()>{
    // Every command but the reading ones comes with the present mark.
    ensure!(!(p.content_key_tag.as_deref().is_some_and(ContentKeyMaterial::is_old_mark)&&material.is_some_and(|m|ContentKeyMaterial::is_native_tag(m.key_tag()))),
        "V4 workspace of an older build is read-only: read its file out and create a new workspace for it");
    ensure!(p.content_key_tag==material.map(|m|m.key_tag().to_owned())&&p.transform.encrypt==material.is_some(),"V4 content key differs");Ok(())
}
pub(crate) fn put_first(state:&Path,path:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit first put required");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    put_owned(&owner,&key,&codec,path,material.as_ref())
}
pub(crate) fn put_first_registered(family:ManagedFamilyLease,path:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit first put required");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    put_owned(&owner,&key,&codec,path,material.as_ref())
}
fn put_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");material_matches(p,material)?;watch::ensure_uncontrolled_mutation(owner)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let result=store.export_attach_selected_first(key,p.route.clone(),REVISION,&p.workspace,path,&p.logical_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),p.transform.clone(),material,codec,||owner.current(),0)?;
    let committed=result==FirstCommitV4::CommittedPhysicalHead;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":if committed{"committed_baseline_observed"}else{"held_after_attempt"},
        "generation":if committed{Some(1)}else{None},"baseline_observed":committed,"automatic_sync":false,"explorer_badge_published":false}))
}
fn open_owner_read_retry(state:&Path,secret:&str)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    let start=std::time::Instant::now();
    loop{
        match open_owner(state,secret){
            Ok(v)=>return Ok(v),
            Err(e) if e.chain().any(|c|c.downcast_ref::<std::io::Error>().and_then(|io|io.raw_os_error()).is_some_and(|n|matches!(n,32|33)))
                &&start.elapsed()<std::time::Duration::from_secs(30)=>{
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e)=>return Err(e),
        }
    }
}
pub(crate) fn read_first(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit first read required");let secret=master()?;
    let(owner,key,codec)=open_owner_read_retry(state,&secret)?;let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_owned(&owner,&key,&codec,path,output,material.as_ref())
}
pub(crate) fn read_first_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;
    ensure!(execute&&path_allowed(path),"V4 explicit first read required");let secret=master()?;
    let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_owned(&owner,&key,&codec,path,output,material.as_ref())
}
fn read_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,output:&Path,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");material_matches(p,material)?;
    let output=security::new_path(output)?;let parent=output.parent().context("V4 output parent")?;
    disjoint(&[parent,&p.workspace,&p.state,&p.repository])?;watch::ensure_cold_output_disjoint(owner,parent)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    store.cold_read_selected_first(key,p.route.clone(),REVISION,path,&p.logical_id,&p.state.join(JOURNAL),&output,
        &p.workspace_id,material,codec,||owner.current())?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"cold_read_verified","generation":1,
        "automatic_sync":false,"explorer_badge_published":false}))
}

#[cfg(test)]
#[test]
fn managed_streaming_v4_explicit_owner_first_put_cold_no_replay()->Result<()>{
    // No process-global env writes: these are the same private owned
    // implementations called by CLI wrappers after reading local secrets.
    let base=std::env::temp_dir().canonicalize()?;
    let owned=base.join(format!("o-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for p in [&w,&s,&o]{security::create_private(p)?;}
    let source=w.join("a.bin");let expected=vec![0x4bu8;4*1024*1024+17];
    let mut f=security::open_move_locked(&source,true)?;f.write_all(&expected)?;f.sync_all()?;drop(f);
    let secret="synthetic-owned-v4-master";
    assert!(init_owned(&s,&w,&r,"a.bin","off",false,4194304,false,secret,None).is_err());
    assert!(absent(&r).is_ok());exact_names(&s,&[])?;
    let initialized=init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
    assert_eq!(initialized["status"],"fresh_initialized");
    assert!(open_owner(&s,"wrong-synthetic-key").is_err());
    assert!(init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None).is_err());
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert!(put_owned(&owner,&key,&codec,"unselected.bin",None).is_err());
    exact_names(&s.join(JOURNAL),&[])?;exact_names(&r.join(DIRS[0]),&[])?;
    let committed=put_owned(&owner,&key,&codec,"a.bin",None)?;
    assert_eq!(committed["status"],"committed_baseline_observed");
    assert_eq!(committed["explorer_badge_published"],false);
    assert!(put_owned(&owner,&key,&codec,"a.bin",None).is_err());
    let profile_digest=owner.profile.as_ref().context("fixture profile")?.1.digest.clone();
    let source_handle=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
    let source_id=security::locked_id(&source_handle)?;drop(source_handle);
    drop(owner);drop(key);drop(codec);
    // Actual authenticated owner path, not an injected synthetic profile digest.
    with_current_layout(&s,"a.bin",secret,None,|proof,recheck|{
        recheck()?;assert_eq!(proof.profile_digest(),profile_digest);assert_eq!(proof.source_file_id(),source_id);
        assert_eq!(proof.generation(),1);assert_eq!(proof.previous_catalog_seal_digest(),None);assert_eq!(proof.previous_baseline_digest(),None);
        assert!(proof.actual_split());assert_eq!(proof.data_parts(),2);assert_eq!(proof.row().logical_digest,hash(&expected));
        recheck()
    })?;
    assert!(with_current_layout(&s,"unselected.bin",secret,None,|_,_|Ok(())).is_err());
    assert!(with_current_layout(&s,"a.bin","wrong-synthetic-key",None,|_,_|Ok(())).is_err());
    // Same held physical source ID/extent but changed bytes cannot issue a
    // current layout. Only this test-owned fixture is modified; catalog and
    // baseline remain exact historical bytes.
    let mut changed=fs::OpenOptions::new().write(true).open(&source)?;changed.write_all(&[0x7c])?;changed.sync_all()?;drop(changed);
    let held=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
    assert_eq!(security::locked_id(&held)?,source_id);assert_eq!(held.metadata()?.len(),expected.len() as u64);drop(held);
    assert!(with_current_layout(&s,"a.bin",secret,None,|_,_|Ok(())).is_err());
    fs::remove_file(&source)?;
    assert!(with_current_layout(&s,"a.bin",secret,None,|_,_|Ok(())).is_err());
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert!(read_owned(&owner,&key,&codec,"unselected.bin",&o.join("bad.bin"),None).is_err());
    let out=o.join("result.bin");
    assert_eq!(read_owned(&owner,&key,&codec,"a.bin",&out,None)?["status"],"cold_read_verified");
    assert_eq!(fs::read(&out)?,expected);
    assert!(read_owned(&owner,&key,&codec,"a.bin",&out,None).is_err());
    lease.verify()?;Ok(())
}

#[cfg(test)]
#[test]
fn a_workspace_with_the_old_key_mark_is_read_with_its_key_and_never_written()->Result<()>{
    let base=std::env::temp_dir().canonicalize()?;
    let owned=base.join(format!("k-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for p in [&w,&s,&o]{security::create_private(p)?;}
    let source=w.join("a.bin");let expected=vec![0x4bu8;4*1024*1024+17];
    let mut f=security::open_move_locked(&source,true)?;f.write_all(&expected)?;f.sync_all()?;drop(f);
    let secret="synthetic-owned-v4-master";
    let with=|password:&str,old_mark|->Result<ContentSecret>{Ok(ContentSecret{password:Zeroizing::new(password.into()),
        salt:Some(Zeroizing::new("synthetic salt".into())),crypt:RcloneCrypt::new_with_internal_digest_key(password,Some("synthetic salt"))?,old_mark})};
    let old=with("synthetic password",true)?;let present=with("synthetic password",false)?;let other=with("other password",true)?;
    // Only the key mark differs from what the present build stores.
    init_owned(&s,&w,&r,"a.bin","off",true,4194304,true,secret,Some(&old.material()?))?;
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert!(owner.profile.as_ref().context("fixture profile")?.0.content_key_tag.as_deref().is_some_and(ContentKeyMaterial::is_old_mark));
    let refused=put_owned(&owner,&key,&codec,"a.bin",Some(&present.material()?)).unwrap_err().to_string();
    assert!(refused.contains("read-only"),"{refused}");
    exact_names(&s.join(JOURNAL),&[])?;exact_names(&r.join(DIRS[0]),&[])?;
    put_owned(&owner,&key,&codec,"a.bin",Some(&old.material()?))?;
    assert!(sync_next_owned(&owner,&key,&codec,"a.bin",1,Some(&present.material()?),0).is_err());
    let out=o.join("result.bin");
    assert!(read_owned(&owner,&key,&codec,"a.bin",&out,Some(&other.material()?)).is_err());
    // The mark alone is no proof: with the right mark and another key nothing is given out.
    let forged=ContentKeyMaterial::with_old_mark(1,&other.crypt,"synthetic password",Some("synthetic salt"));
    assert!(read_owned(&owner,&key,&codec,"a.bin",&out,Some(&forged)).is_err());
    assert!(!out.exists());
    assert_eq!(read_owned(&owner,&key,&codec,"a.bin",&out,Some(&old.material()?))?["status"],"cold_read_verified");
    assert_eq!(fs::read(&out)?,expected);
    lease.verify()?;Ok(())
}

// Detached crate-private bridge entry: authenticated profile opened anew,
// exact selected current scope and current physical verification retained
// across a callback. No live native caller or public policy mutation.
pub(crate) fn with_current_layout<T>(state:&Path,selected:&str,master:&str,content_key:Option<&ContentKeyMaterial<'_>>,
    use_proof:impl FnOnce(&CurrentV4LayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let(owner,key,codec)=open_owner(state,master)?;let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(selected==p.selected&&path_allowed(selected),"V4 layout path not selected");material_matches(p,content_key)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)?;
    store.with_current_selected_layout(&key,&p.route,REVISION,selected,&p.logical_id,&p.workspace,&p.workspace_id,
        &p.state.join(JOURNAL),&blob.digest,content_key,&codec,||owner.current(),use_proof)
}
// Explicit current catalog generation gate. Do not fall back from a failed
// or interrupted newer generation to the older proof.
#[doc(hidden)] pub fn with_current_layout_at_generation<T>(state:&Path,selected:&str,expected_generation:u64,master:&str,
    content_key:Option<&ContentKeyMaterial<'_>>,
    use_proof:impl FnOnce(&CurrentV4LayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    use super::successor::chain::MAX_CHAIN_GENERATIONS;
    ensure!((1..=MAX_CHAIN_GENERATIONS).contains(&expected_generation),"V4 current proof expected generation unsupported");
    if expected_generation==1{return with_current_layout(state,selected,master,content_key,use_proof)}
    let(owner,key,codec)=open_owner(state,master)?;let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(selected==p.selected&&path_allowed(selected),"V4 successor layout path not selected");material_matches(p,content_key)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)?;
    if expected_generation==2{
        return store.with_current_second_layout(&key,&p.route,REVISION,selected,&p.logical_id,&p.workspace,&p.workspace_id,
            &p.state.join(JOURNAL),&blob.digest,content_key,&codec,||owner.current(),use_proof);
    }
    store.with_current_chain_layout(&key,&p.route,REVISION,selected,&p.logical_id,&p.workspace,&p.workspace_id,
        &p.state.join(JOURNAL),&blob.digest,expected_generation,content_key,&codec,||owner.current(),use_proof)
}
pub(crate) fn with_current_latest_layout<T>(state:&Path,selected:&str,master:&str,
    content_key:Option<&ContentKeyMaterial<'_>>,
    use_proof:impl FnOnce(&CurrentV4LayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    let(owner,key,codec)=open_owner(state,master)?;let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(selected==p.selected&&path_allowed(selected),"V4 latest layout path not selected");material_matches(p,content_key)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)?;
    let head=store.inspect_committed_state(&key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,content_key,&codec,||owner.current())?;
    ensure!(head.generation>=1,"V4 no committed generation for current layout proof");
    drop(store);drop(owner);drop(key);drop(codec);
    with_current_layout_at_generation(state,selected,head.generation,master,content_key,use_proof)
}

// Explicit second selected revision only. No ordinary sync, background
// scheduler, generation3, automatic retry, or first-history reinterpretation.
pub(crate) fn sync_next(state:&Path,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&expected==1&&path_allowed(path),"V4 explicit second selected sync requires expected generation1");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 next path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    sync_next_owned(&owner,&key,&codec,path,expected,material.as_ref(),0)
}
pub(crate) fn sync_next_registered(family:ManagedFamilyLease,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&expected==1&&path_allowed(path),"V4 explicit second selected sync requires expected generation1");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 next path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    sync_next_owned(&owner,&key,&codec,path,expected,material.as_ref(),0)
}
fn sync_next_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,expected:u64,
    material:Option<&ContentKeyMaterial<'_>>,fault:u8)->Result<serde_json::Value>{
    use super::successor::SecondOutcome;
    let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(expected==1&&p.selected==path,"V4 second expected generation/selection differs");material_matches(p,material)?;watch::ensure_uncontrolled_mutation(owner)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let outcome=store.sync_second_selected(key,&p.route,REVISION,&p.workspace,&p.workspace_id,path,&p.logical_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||owner.current(),fault)?;
    let(status,generation,observed)=match outcome{
        SecondOutcome::NoChange=>("no_change",Some(1),true),
        SecondOutcome::CommittedGeneration2=>("committed_baseline_observed",Some(2),true),
        SecondOutcome::UncertainAfterAttempt=>("held_after_attempt",None,false),
    };
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":status,"generation":generation,"baseline_observed":observed,
        "automatic_sync":false,"explorer_badge_published":false}))
}
pub(crate) fn read_next(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit second cold read required");
    let secret=master()?;let(owner,key,codec)=open_owner_read_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;ensure!(p.selected==path,"V4 next read path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_next_owned(&owner,&key,&codec,path,output,material.as_ref())
}
pub(crate) fn read_next_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;
    ensure!(execute&&path_allowed(path),"V4 explicit second cold read required");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;ensure!(p.selected==path,"V4 next read path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_next_owned(&owner,&key,&codec,path,output,material.as_ref())
}
fn read_next_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,output:&Path,
    material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;ensure!(p.selected==path,"V4 next read path not selected");
    material_matches(p,material)?;
    let output=security::new_path(output)?;let parent=output.parent().context("V4 next output parent")?;
    disjoint(&[parent,&p.workspace,&p.state,&p.repository])?;watch::ensure_cold_output_disjoint(owner,parent)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    store.read_second_selected(key,&p.route,REVISION,path,&p.logical_id,&p.workspace_id,&p.state.join(JOURNAL),&output,
        &blob.digest,material,codec,||owner.current())?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"cold_read_verified","generation":2,
        "automatic_sync":false,"explorer_badge_published":false}))
}
#[cfg(test)]
fn second_selected_fixture(fault:u8)->Result<()>{
    if fault==2{
        // Same later selector: deterministic classification of an actual
        // outer post-callback recheck error vs a pre-attempt refusal.
        use super::successor::{classify_second_result,SecondOutcome};
        assert!(classify_second_result(false,Err(anyhow::anyhow!("before attempt"))).is_err());
        assert_eq!(classify_second_result(true,Err(anyhow::anyhow!("late proof verification")))?,
            SecondOutcome::UncertainAfterAttempt);
        assert_eq!(classify_second_result(true,Ok(SecondOutcome::CommittedGeneration2))?,SecondOutcome::CommittedGeneration2);
    }
    let base=std::env::temp_dir().canonicalize()?;
    let owned=base.join(format!("n-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for p in [&w,&s,&o]{security::create_private(p)?;}
    let source=w.join("a.bin");let mut first=vec![0x4bu8;4*1024*1024+17];
    let mut f=security::open_move_locked(&source,true)?;
    f.write_all(&first)?;f.sync_all()?;drop(f);
    let secret="synthetic-v4-next-master";init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert_eq!(put_owned(&owner,&key,&codec,"a.bin",None)?["generation"],1);
    let(p,_)=owner.profile.as_ref().context("fixture profile")?;
    let head1=gen(&p.repository.join(DIRS[1]),1);let journal=p.state.join(JOURNAL);
    let old_head=fs::read(&head1)?;let old_baseline=fs::read(journal.join("baseline.v4"))?;
    let old_manifest=fs::read(journal.join("manifest.v4"))?;
    assert_eq!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0)?["status"],"no_change");
    assert!(absent(&journal.join("next")).is_ok());
    assert!(sync_next_owned(&owner,&key,&codec,"a.bin",0,None,0).is_err());
    assert!(sync_next_owned(&owner,&key,&codec,"unselected",1,None,0).is_err());
    // Same selected path, different physical file is not authority for a
    // successor. Replace/restore only this synthetic fixture before any state write.
    let saved_source=w.join("fixture-original.bin");fs::rename(&source,&saved_source)?;
    let mut replacement=security::open_move_locked(&source,true)?;
    replacement.write_all(&first)?;replacement.sync_all()?;drop(replacement);
    assert!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0).is_err());
    assert!(absent(&journal.join("next")).is_ok());fs::remove_file(&source)?;fs::rename(&saved_source,&source)?;
    // Change only this fixture's selected file in place, preserving its
    // original physical identity and extent.
    let f=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
    let id=security::locked_id(&f)?;drop(f);
    let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0x9d])?;f.sync_all()?;drop(f);
    let f=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
    assert_eq!(security::locked_id(&f)?,id);assert_eq!(f.metadata()?.len(),first.len() as u64);drop(f);first[0]=0x9d;
    let result=sync_next_owned(&owner,&key,&codec,"a.bin",1,None,fault)?;
    assert_eq!(result["status"],if fault==0{"committed_baseline_observed"}else{"held_after_attempt"});
    let gen2=gen(&p.repository.join(DIRS[1]),2);let next_baseline=journal.join("next").join("baseline.v4");
    if fault==1{assert!(absent(&gen2).is_ok());assert!(absent(&next_baseline).is_ok());}
    else{security::ordinary(&gen2,false)?;if fault==0{security::ordinary(&next_baseline,false)?;}else{assert!(absent(&next_baseline).is_ok());}}
    assert_eq!(fs::read(&head1)?,old_head);assert_eq!(fs::read(journal.join("baseline.v4"))?,old_baseline);
    assert_eq!(fs::read(journal.join("manifest.v4"))?,old_manifest);
    // Observe exact physical root identities and retained stage/census after
    // either synthetic interruption, not merely the logical error status.
    assert_eq!(security::identity(&p.workspace,true)?,p.workspace_id);
    assert_eq!(security::identity(&p.state,true)?,p.state_id);
    assert_eq!(security::identity(&p.repository,true)?,p.repository_id);
    exact_names(&journal,&["selected.pending","manifest.v4","baseline.v4","p5","next"])?;
    let next_journal=journal.join("next");
    if fault==0{exact_names(&next_journal,&["selected.pending","p5","manifest.v4","baseline.v4"])?;}
    else{exact_names(&next_journal,&["selected.pending","p5","manifest.v4"])?;}
    let names=|path:&Path|->Result<Vec<String>>{
        fs::read_dir(path)?.map(|e|e?.file_name().into_string().map_err(|_|anyhow::anyhow!("fixture nonunicode census"))).collect()
    };
    let groups=names(&p.repository.join(DIRS[0]))?;
    assert_eq!(groups.len(),2);assert!(groups.iter().all(|n|opaque(n)));
    for group in &groups{security::private_dir(&p.repository.join(DIRS[0]).join(group))?;}
    let proposal_names=names(&p.repository.join(DIRS[2]))?;
    let intents:std::collections::BTreeSet<_>=proposal_names.iter().filter_map(|n|n.strip_suffix(".v4-intent")).collect();
    let attempts:std::collections::BTreeSet<_>=proposal_names.iter().filter_map(|n|n.strip_suffix(".v4-attempt")).collect();
    assert_eq!(proposal_names.len(),4);assert_eq!(intents.len(),2);assert_eq!(intents,attempts);
    assert!(intents.iter().all(|n|opaque(n)));
    let old_catalog:StreamingCatalogWireV4=key.open(CATALOG_DOMAIN,"1",&old_head)?;let old=old_catalog.first_row_scope()?;
    assert!(intents.contains(old.proposal_id.as_str()));
    let next_id=intents.iter().copied().find(|id|*id!=old.proposal_id.as_str()).context("fixture next proposal")?;
    let next_storage=storage_id(&old.logical_id,next_id);
    exact_names(&p.repository.join(DIRS[0]),&[&old.storage_id,&next_storage])?;
    if fault==1{
        let stage=format!(".staging-v4-{next_id}");
        exact_names(&p.repository.join(DIRS[1]),&["generation-00000000000000000001",&stage])?;
    }else{exact_names(&p.repository.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"])?;}
    assert_eq!(fs::read(&source)?,first);
    assert!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0).is_err());
    let first_catalog_digest=hash(&old_head);let first_baseline_digest=hash(&old_baseline);
    drop(owner);drop(key);drop(codec);
    assert!(with_current_layout_at_generation(&s,"a.bin",1,secret,None,|_,_|Ok(())).is_err());
    assert!(with_current_layout_at_generation(&s,"a.bin",3,secret,None,|_,_|Ok(())).is_err());
    if fault==0{
        with_current_layout_at_generation(&s,"a.bin",2,secret,None,|proof,verify|{
            verify()?;assert_eq!(proof.generation(),2);
            assert_eq!(proof.previous_catalog_seal_digest(),Some(first_catalog_digest.as_str()));
            assert_eq!(proof.previous_baseline_digest(),Some(first_baseline_digest.as_str()));
            assert_ne!(proof.catalog_seal_digest(),first_catalog_digest);assert_ne!(proof.baseline_digest(),first_baseline_digest);
            assert_eq!(proof.row().logical_digest,hash(&first));assert_eq!(proof.source_file_id(),id);
            assert!(proof.actual_split());assert_eq!(proof.data_parts(),2);verify()
        })?;
        // Same ID/size new drift invalidates latest live proof, never falls
        // back to first; historical committed generation2 remains cold-readable.
        let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0x8e])?;f.sync_all()?;drop(f);
        let f=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
        assert_eq!(security::locked_id(&f)?,id);assert_eq!(f.metadata()?.len(),first.len() as u64);drop(f);
        assert!(with_current_layout_at_generation(&s,"a.bin",2,secret,None,|_,_|Ok(())).is_err());
    }else{
        assert!(with_current_layout_at_generation(&s,"a.bin",2,secret,None,|_,_|Ok(())).is_err());
    }
    // Independent owner reopen. Cold read does not rely on original source.
    fs::remove_file(&source)?;
    assert!(with_current_layout_at_generation(&s,"a.bin",2,secret,None,|_,_|Ok(())).is_err());
    let(owner,key,codec)=open_owner(&s,secret)?;let out=o.join("next.bin");
    assert!(read_owned(&owner,&key,&codec,"a.bin",&o.join("old.bin"),None).is_err()); // old first reader fail closed after successor
    if fault==0{
        assert_eq!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None)?["generation"],2);
        assert_eq!(fs::read(&out)?,first);
        assert!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None).is_err());
    }else{
        assert!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None).is_err());assert!(absent(&out).is_ok());
    }
    assert_eq!(fs::read(&head1)?,old_head);assert_eq!(fs::read(journal.join("baseline.v4"))?,old_baseline);
    lease.verify()?;Ok(())
}
#[cfg(test)]
#[test] fn managed_streaming_v4_selected_second_generation_cold_exact()->Result<()>{second_selected_fixture(0)}
#[cfg(test)]
#[test] fn managed_streaming_v4_selected_second_stopped_no_replay()->Result<()>{second_selected_fixture(1)}
#[cfg(test)]
#[test] fn managed_streaming_v4_selected_second_lost_reply_no_replay()->Result<()>{second_selected_fixture(2)}

#[cfg(test)]
#[test]
fn managed_streaming_v4_second_split_to_nonsplit_current_proof()->Result<()>{
    // Distinct actual transition on a single private synthetic file: initial
    // committed primary split, then same physical source becomes smaller.
    // No native registration, ID7 publication/clear or ordinary sync entry.
    let base=std::env::temp_dir().canonicalize()?;
    let owned=base.join(format!("sn-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for p in [&w,&s,&o]{security::create_private(p)?;}
    let source=w.join("a.bin");let first=vec![0x4bu8;4*1024*1024+17];
    let smaller=vec![0xd3u8;4095];
    let mut f=security::open_move_locked(&source,true)?;
    f.write_all(&first)?;f.sync_all()?;drop(f);
    let secret="synthetic-v4-split-to-single-master";
    let init=init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
    assert_eq!(init["status"],"fresh_initialized");assert_eq!(init["explorer_badge_published"],false);
    let(owner,key,codec)=open_owner(&s,secret)?;
    let first_result=put_owned(&owner,&key,&codec,"a.bin",None)?;
    assert_eq!(first_result["generation"],1);assert_eq!(first_result["explorer_badge_published"],false);
    let(p,_)=owner.profile.as_ref().context("fixture profile")?;
    let head1=gen(&p.repository.join(DIRS[1]),1);let journal=p.state.join(JOURNAL);
    let old_head=fs::read(&head1)?;let old_baseline=fs::read(journal.join("baseline.v4"))?;
    let old_manifest=fs::read(journal.join("manifest.v4"))?;
    let repo_root=p.repository.clone();let repo_identity=p.repository_id.clone();
    let state_identity=p.state_id.clone();let workspace_identity=p.workspace_id.clone();
    drop(owner);drop(key);drop(codec);
    // Capture historical observation only from a genuinely live generation1
    // proof, not from configuration or a fabricated row.
    let(old_catalog_digest,old_baseline_digest,old_source_id,old_logical_id,old_storage_id,old_manifest_digest)=
        with_current_layout_at_generation(&s,"a.bin",1,secret,None,|proof,verify|{
            verify()?;assert_eq!(proof.generation(),1);
            assert!(proof.actual_split());assert_eq!(proof.data_parts(),2);
            assert!(matches!(proof.manifest().data_group.outcome,WireSplitOutcome::Split{data_parts:2}));
            assert_eq!(proof.row().logical_bytes,first.len() as u64);
            assert_eq!(proof.row().logical_digest,hash(&first));
            assert_eq!(proof.previous_catalog_seal_digest(),None);assert_eq!(proof.previous_baseline_digest(),None);
            verify()?;
            Ok((proof.catalog_seal_digest().to_owned(),proof.baseline_digest().to_owned(),proof.source_file_id().to_owned(),
                proof.row().logical_id.clone(),proof.row().storage_id.clone(),proof.row().sealed_manifest_digest.clone()))
        })?;
    assert_eq!(old_catalog_digest,hash(&old_head));assert_eq!(old_baseline_digest,hash(&old_baseline));
    assert_eq!(old_manifest_digest,hash(&old_manifest));
    // Truncate in place; never replace/rename the original selected source.
    let mut f=fs::OpenOptions::new().write(true).open(&source)?;
    f.set_len(smaller.len() as u64)?;f.write_all(&smaller)?;f.sync_all()?;drop(f);
    let held=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
    assert_eq!(security::locked_id(&held)?,old_source_id);assert_eq!(held.metadata()?.len(),smaller.len() as u64);drop(held);
    assert!(with_current_layout_at_generation(&s,"a.bin",1,secret,None,|_,_|Ok(())).is_err()); // byte drift, prior proof retired
    let(owner,key,codec)=open_owner(&s,secret)?;
    let second_result=sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0)?;
    assert_eq!(second_result["status"],"committed_baseline_observed");assert_eq!(second_result["generation"],2);
    assert_eq!(second_result["baseline_observed"],true);assert_eq!(second_result["explorer_badge_published"],false);
    assert!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0).is_err());
    drop(owner);drop(key);drop(codec);
    assert!(with_current_layout_at_generation(&s,"a.bin",1,secret,None,|_,_|Ok(())).is_err());
    // A new current nonsplit observation, *not* permission to clear a badge:
    // exact newer authenticated catalog, own same item, and old split chain.
    let(new_storage_id,new_catalog_digest,new_baseline_digest)=with_current_layout_at_generation(&s,"a.bin",2,secret,None,|proof,verify|{
        verify()?;assert_eq!(proof.generation(),2);
        assert_eq!(proof.previous_catalog_seal_digest(),Some(old_catalog_digest.as_str()));
        assert_eq!(proof.previous_baseline_digest(),Some(old_baseline_digest.as_str()));
        assert_eq!(proof.row().logical_id,old_logical_id);
        assert_eq!(proof.source_file_id(),old_source_id);assert_eq!(proof.row().logical_bytes,smaller.len() as u64);
        assert_eq!(proof.row().logical_digest,hash(&smaller));
        assert!(!proof.actual_split());assert_eq!(proof.data_parts(),1);assert_eq!(proof.data_wire_bytes(),smaller.len() as u64);
        assert!(matches!(proof.manifest().data_group.outcome,WireSplitOutcome::PassThrough));
        assert!(proof.manifest().sidecar_group.is_none());
        assert_ne!(proof.row().storage_id,old_storage_id);assert_ne!(proof.row().sealed_manifest_digest,old_manifest_digest);
        verify()?;Ok((proof.row().storage_id.clone(),proof.catalog_seal_digest().to_owned(),proof.baseline_digest().to_owned()))
    })?;
    assert_ne!(new_catalog_digest,old_catalog_digest);assert_ne!(new_baseline_digest,old_baseline_digest);
    assert_eq!(fs::read(&head1)?,old_head);assert_eq!(fs::read(journal.join("baseline.v4"))?,old_baseline);
    assert_eq!(fs::read(journal.join("manifest.v4"))?,old_manifest);
    exact_names(&repo_root.join(DIRS[0]),&[&old_storage_id,&new_storage_id])?;
    security::private_dir(&repo_root.join(DIRS[0]).join(&old_storage_id))?;
    security::private_dir(&repo_root.join(DIRS[0]).join(&new_storage_id))?;
    assert_eq!(security::identity(&repo_root,true)?,repo_identity);
    assert_eq!(security::identity(&s,true)?,state_identity);assert_eq!(security::identity(&w,true)?,workspace_identity);
    // Cold read has no access to original source bytes; both immutable
    // histories are independently authenticated/read while new output is held.
    fs::remove_file(&source)?;
    assert!(with_current_layout_at_generation(&s,"a.bin",2,secret,None,|_,_|Ok(())).is_err());
    let(owner,key,codec)=open_owner(&s,secret)?;let out=o.join("nonsplit.bin");
    let cold=read_next_owned(&owner,&key,&codec,"a.bin",&out,None)?;
    assert_eq!(cold["status"],"cold_read_verified");assert_eq!(cold["generation"],2);
    assert_eq!(cold["explorer_badge_published"],false);assert_eq!(fs::read(&out)?,smaller);
    assert!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None).is_err());
    assert_eq!(fs::read(&head1)?,old_head);assert_eq!(fs::read(journal.join("baseline.v4"))?,old_baseline);
    assert_eq!(fs::read(journal.join("manifest.v4"))?,old_manifest);
    lease.verify()?;Ok(())
}

#[cfg(test)]
#[test]
fn managed_streaming_v4_chain_seed_and_prepare_third_from_actual_history()->Result<()>{
    use super::successor::chain::PreparedThirdOutcome;
    let base=std::env::temp_dir().canonicalize()?;
    let owned=base.join(format!("c-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for p in [&w,&s,&o]{security::create_private(p)?;}
    let source=w.join("a.bin");let mut expected=vec![0x6du8;4*1024*1024+17];
    let mut f=security::open_move_locked(&source,true)?;f.write_all(&expected)?;f.sync_all()?;drop(f);
    let secret="synthetic-real-v4-chain-seed-master";init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert_eq!(put_owned(&owner,&key,&codec,"a.bin",None)?["generation"],1);
    let f=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
    let source_id=security::locked_id(&f)?;drop(f);
    let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0x72])?;f.sync_all()?;drop(f);expected[0]=0x72;
    assert_eq!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0)?["generation"],2);
    let(p,blob)=owner.profile.as_ref().context("fixture actual profile")?;
    let journal=p.state.join(JOURNAL);let scratch=p.state.join(SCRATCH);
    let head2=fs::read(gen(&p.repository.join(DIRS[1]),2))?;let baseline2=fs::read(journal.join("next").join("baseline.v4"))?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)?;
    store.with_actual_chain_seed(&key,&p.route,REVISION,"a.bin",&p.logical_id,&p.workspace_id,&journal,&blob.digest,None,&codec,
        ||owner.current(),|history,verify|{
            verify()?;assert_eq!(history.generation()?,2);assert_eq!(history.retained_generations(),2);
            assert_eq!(history.retained_members(),6);verify()
        })?;
    let unchanged:PreparedThirdOutcome<()>=store.with_prepared_third_selection(&key,&p.route,REVISION,"a.bin",&p.logical_id,&p.workspace,&p.workspace_id,
        &journal,&scratch,&blob.digest,None,&codec,||owner.current(),|_,_|anyhow::bail!("no-op cannot issue proposal"))?;
    assert!(matches!(unchanged,PreparedThirdOutcome::NoChange));assert!(absent(&journal.join("chain")).is_ok());
    let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0x83])?;f.sync_all()?;drop(f);
    let mut third=expected.clone();third[0]=0x83;
    let prepared=store.with_prepared_third_selection(&key,&p.route,REVISION,"a.bin",&p.logical_id,&p.workspace,&p.workspace_id,
        &journal,&scratch,&blob.digest,None,&codec,||owner.current(),|selection,verify|{
            verify()?;assert_eq!(selection.expected_generation(),2);assert_eq!(selection.next_generation(),3);
            assert_eq!(selection.prior_catalog_digest(),hash(&head2));assert_eq!(selection.prior_baseline_digest(),hash(&baseline2));
            assert_eq!(selection.source_file_id(),source_id);assert_eq!(selection.source_bytes(),third.len() as u64);
            assert_eq!(selection.source_digest(),hash(&third));assert!(opaque(selection.proposal_id()));assert!(opaque(selection.storage_id()));
            verify()?;Ok(selection.storage_id().to_owned())
        })?;
    let storage=match prepared{PreparedThirdOutcome::Prepared(value)=>value,_=>anyhow::bail!("changed source should prepare third")};
    assert!(absent(&p.repository.join(DIRS[0]).join(storage)).is_ok());assert!(absent(&journal.join("chain")).is_ok());
    assert!(absent(&gen(&p.repository.join(DIRS[1]),3)).is_ok());
    assert_eq!(fs::read(gen(&p.repository.join(DIRS[1]),2))?,head2);
    assert_eq!(fs::read(journal.join("next").join("baseline.v4"))?,baseline2);
    drop(store);drop(owner);drop(key);drop(codec);
    assert_eq!(fs::read(&source)?,third);fs::remove_file(&source)?;
    let(owner,key,codec)=open_owner(&s,secret)?;let out=o.join("still-generation2.bin");
    assert_eq!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None)?["generation"],2);
    assert_eq!(fs::read(&out)?,expected);lease.verify()?;Ok(())
}

pub(crate) fn sync_third(state:&Path,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&expected==2&&path_allowed(path),"V4 explicit third selected sync requires expected generation2");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 third path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    sync_third_owned(&owner,&key,&codec,path,expected,material.as_ref(),0)
}
pub(crate) fn sync_third_registered(family:ManagedFamilyLease,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&expected==2&&path_allowed(path),"V4 explicit third selected sync requires expected generation2");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 third path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    sync_third_owned(&owner,&key,&codec,path,expected,material.as_ref(),0)
}
fn sync_third_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,expected:u64,
    material:Option<&ContentKeyMaterial<'_>>,fault:u8)->Result<serde_json::Value>{
    use super::successor::chain::ThirdOutcome;
    let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(expected==2&&p.selected==path,"V4 third expected generation/selection differs");material_matches(p,material)?;watch::ensure_uncontrolled_mutation(owner)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let outcome=store.sync_third_selected(key,&p.route,REVISION,path,&p.logical_id,&p.workspace,&p.workspace_id,&p.state.join(JOURNAL),
        &p.state.join(SCRATCH),&blob.digest,material,codec,||owner.current(),fault)?;
    let(status,generation,observed)=match outcome{
        ThirdOutcome::NoChange=>("no_change",Some(2),true),
        ThirdOutcome::CommittedGeneration3=>("committed_baseline_observed",Some(3),true),
        ThirdOutcome::UncertainAfterAttempt=>("held_after_attempt",None,false),
    };
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":status,"generation":generation,"baseline_observed":observed,
        "automatic_sync":false,"explorer_badge_published":false}))
}
pub(crate) fn read_third(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit third cold read required");
    let secret=master()?;let(owner,key,codec)=open_owner_read_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 third read path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_third_owned(&owner,&key,&codec,path,output,material.as_ref())
}
pub(crate) fn read_third_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;
    ensure!(execute&&path_allowed(path),"V4 explicit third cold read required");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 third read path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_third_owned(&owner,&key,&codec,path,output,material.as_ref())
}
fn read_third_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,output:&Path,
    material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 third read path not selected");material_matches(p,material)?;
    let output=security::new_path(output)?;let parent=output.parent().context("V4 third output parent")?;
    disjoint(&[parent,&p.workspace,&p.state,&p.repository])?;watch::ensure_cold_output_disjoint(owner,parent)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    store.read_third_selected(key,&p.route,REVISION,path,&p.logical_id,&p.workspace,&p.workspace_id,&p.state,&p.state.join(JOURNAL),
        &output,&blob.digest,material,codec,||owner.current())?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"cold_read_verified","generation":3,
        "automatic_sync":false,"explorer_badge_published":false}))
}
pub(crate) fn sync_generation(state:&Path,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{
    use super::successor::chain::MAX_CHAIN_GENERATIONS;
    ensure!(execute&&(1..=MAX_CHAIN_GENERATIONS).contains(&expected)&&path_allowed(path),"V4 explicit generation sync requires expected 1..=8 and execute");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 generation sync path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    sync_generation_owned(&owner,&key,&codec,path,expected,material.as_ref(),0)
}
pub(crate) fn sync_generation_registered(family:ManagedFamilyLease,path:&str,expected:u64,execute:bool)->Result<serde_json::Value>{
    use super::successor::chain::MAX_CHAIN_GENERATIONS;
    ensure!(execute&&(1..=MAX_CHAIN_GENERATIONS).contains(&expected)&&path_allowed(path),"V4 explicit generation sync requires expected 1..=8 and execute");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 generation sync path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    sync_generation_owned(&owner,&key,&codec,path,expected,material.as_ref(),0)
}
fn sync_generation_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,expected:u64,
    material:Option<&ContentKeyMaterial<'_>>,fault:u8)->Result<serde_json::Value>{
    use super::successor::chain::{ChainSyncOutcome,MAX_CHAIN_GENERATIONS};
    if expected==1{return sync_next_owned(owner,key,codec,path,1,material,fault)}
    let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!((2..=MAX_CHAIN_GENERATIONS).contains(&expected)&&p.selected==path,"V4 expected generation/selection differs");
    material_matches(p,material)?;watch::ensure_uncontrolled_mutation(owner)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let outcome=store.sync_chain_generation_selected(key,&p.route,REVISION,path,&p.logical_id,&p.workspace,&p.workspace_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,expected,||owner.current(),fault)?;
    let(status,generation,observed,hold)=match outcome{
        ChainSyncOutcome::NoChange{generation}=>("no_change",Some(generation),true,false),
        ChainSyncOutcome::Committed{generation}=>("committed_baseline_observed",Some(generation),true,false),
        ChainSyncOutcome::GenerationLimitHold{generation}=>("generation_limit_hold",Some(generation),false,true),
        ChainSyncOutcome::MemberLimitHold{generation,..}=>("member_limit_hold",Some(generation),false,true),
        ChainSyncOutcome::UncertainAfterAttempt=>("held_after_attempt",None,false,true),
    };
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":status,"generation":generation,"baseline_observed":observed,
        "terminal_hold":hold,"automatic_sync":false,"explorer_badge_published":false}))
}
pub(crate) fn read_generation(state:&Path,path:&str,generation:Option<u64>,output:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit generation cold read required");
    let secret=master()?;let(owner,key,codec)=open_owner_read_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 generation read path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_generation_owned(&owner,&key,&codec,path,generation,output,material.as_ref())
}
pub(crate) fn read_generation_registered(family:ManagedFamilyLease,path:&str,generation:Option<u64>,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;
    ensure!(execute&&path_allowed(path),"V4 explicit generation cold read required");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 generation read path not selected");
    let content=ContentSecret::load_to_read(p)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    read_generation_owned(&owner,&key,&codec,path,generation,output,material.as_ref())
}
fn read_generation_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,generation:Option<u64>,
    output:&Path,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,blob)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(p.selected==path,"V4 generation read path not selected");material_matches(p,material)?;
    let output=security::new_path(output)?;let parent=output.parent().context("V4 generation output parent")?;
    disjoint(&[parent,&p.workspace,&p.state,&p.repository])?;watch::ensure_cold_output_disjoint(owner,parent)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let(read_gen,latest_gen,bytes,digest)=store.read_any_committed_selected(key,&p.route,REVISION,path,&p.logical_id,&p.workspace,
        &p.workspace_id,&p.state,&p.state.join(JOURNAL),generation,&output,&blob.digest,material,codec,||owner.current())?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"cold_read_verified","generation":read_gen,
        "latest_generation":latest_gen,"logical_bytes":bytes,"logical_digest":digest,
        "automatic_sync":false,"explorer_badge_published":false}))
}
#[cfg(test)]
fn third_transaction_fixture(fault:u8)->Result<()>{
    fn snapshot(root:&Path,held_owner:Option<&Owner>)->Result<std::collections::BTreeMap<PathBuf,String>>{
        // Owner's actual public/profile files are read from exclusive private
        // archive handles (share_mode(0)); a second path read is a Windows
        // sharing violation. Reuse only the exact held, independently hashed
        // Blob witnesses during this lease. After owner release, repeat the
        // raw file snapshot with no exception and compare the same digest.
        if let Some(owner)=held_owner{ensure!(root==owner.state&&owner.profile.is_some(),"fixture held state snapshot scope");owner.current()?;}
        fn walk(root:&Path,p:&Path,held_owner:Option<&Owner>,out:&mut std::collections::BTreeMap<PathBuf,String>)->Result<()>{
            for entry in fs::read_dir(p)?{let entry=entry?;let path=entry.path();let meta=entry.file_type()?;
                ensure!(!meta.is_symlink(),"synthetic V4 third snapshot symlink");
                if meta.is_dir(){out.insert(path.strip_prefix(root)?.to_owned(),String::from("directory"));walk(root,&path,held_owner,out)?;}
                else{
                    ensure!(meta.is_file(),"synthetic V4 third ordinary entry");
                    let held=held_owner.and_then(|owner|{
                        if path==owner.public_blob.path{Some((&owner.public_blob,&owner.state_lease))}
                        else{owner.profile.as_ref().and_then(|(_,blob)|(path==blob.path).then_some((blob,&owner.state_lease)))}
                    });
                    let digest=if let Some((blob,lease))=held{blob.check(lease)?;blob.digest.clone()}else{hash(&fs::read(&path)?)};
                    out.insert(path.strip_prefix(root)?.to_owned(),digest);
                }
            }Ok(())
        }
        let mut out=std::collections::BTreeMap::new();walk(root,root,held_owner,&mut out)?;
        if let Some(owner)=held_owner{owner.current()?;let(_,blob)=owner.profile.as_ref().context("fixture held profile")?;
            ensure!(out.get(Path::new(PUBLIC))==Some(&owner.public_blob.digest)&&out.get(Path::new(PROFILE))==Some(&blob.digest),
                "fixture exact held public/profile snapshot missing");}
        Ok(out)
    }
    let base=std::env::temp_dir().canonicalize()?;
    let owned=base.join(format!("t-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for dir in [&w,&s,&o]{security::create_private(dir)?;}
    let source=w.join("a.bin");let mut expected=vec![0x9du8;4*1024*1024+11];
    let mut f=security::open_move_locked(&source,true)?;f.write_all(&expected)?;f.sync_all()?;drop(f);
    let secret="synthetic-v4-third-transaction";init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert_eq!(put_owned(&owner,&key,&codec,"a.bin",None)?["generation"],1);
    let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0xab])?;f.sync_all()?;drop(f);expected[0]=0xab;
    assert_eq!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0)?["generation"],2);
    let(p,_)=owner.profile.as_ref().context("third fixture profile")?;
    let journal=p.state.join(JOURNAL);
    let old_repo=snapshot(&r,None)?;let old_state=snapshot(&s,Some(&owner))?;
    let sync=|fault|sync_third_owned(&owner,&key,&codec,"a.bin",2,None,fault);
    let noop=sync(0)?;assert_eq!(noop["status"],"no_change");assert_eq!(noop["generation"],2);
    assert_eq!(snapshot(&r,None)?,old_repo);assert_eq!(snapshot(&s,Some(&owner))?,old_state);
    let original_id=security::identity(&source,false)?;
    let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0xbc])?;f.sync_all()?;drop(f);expected[0]=0xbc;
    let result=sync(fault)?;
    if fault==0{assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["generation"],3);}
    else{assert_eq!(result["status"],"held_after_attempt");assert!(result["generation"].is_null());}
    assert_eq!(result["automatic_sync"],false);assert_eq!(result["explorer_badge_published"],false);
    assert_eq!(security::identity(&source,false)?,original_id);assert_eq!(fs::read(&source)?,expected);
    drop(sync);drop(owner);drop(key);drop(codec);
    let after_repo=snapshot(&r,None)?;let after_state=snapshot(&s,None)?;
    for (path,digest) in &old_repo{assert_eq!(after_repo.get(path),Some(digest),"prior repository byte changed: {path:?}");}
    for (path,digest) in &old_state{assert_eq!(after_state.get(path),Some(digest),"prior state byte changed: {path:?}");}
    let next=gen(&journal.join("chain"),3);let catalog=gen(&r.join(DIRS[1]),3);
    assert_eq!(catalog.exists(),fault!=1);assert_eq!(next.join("baseline.v4").exists(),fault==0);
    assert!(r.join(DIRS[2]).join("chain-00000000000000000003.attempt").exists());
    let(owner,key,codec)=open_owner(&s,secret)?;
    assert!(sync_third_owned(&owner,&key,&codec,"a.bin",2,None,0).is_err());
    assert!(sync_third_owned(&owner,&key,&codec,"a.bin",1,None,0).is_err());
    assert!(read_third_owned(&owner,&key,&codec,"other.bin",&o.join("unselected.bin"),None).is_err());
    let invalid=w.join("must-not-write-in-workspace.bin");
    assert!(read_third_owned(&owner,&key,&codec,"a.bin",&invalid,None).is_err());assert!(absent(&invalid).is_ok());
    let invalid_state=s.join("must-not-write-in-state.bin");
    assert!(read_third_owned(&owner,&key,&codec,"a.bin",&invalid_state,None).is_err());assert!(absent(&invalid_state).is_ok());
    if fault==0{
        let member=old_repo.keys().find(|p|p.starts_with(DIRS[0])&&r.join(p).is_file()&&fs::metadata(r.join(p)).is_ok_and(|m|m.len()>0))
            .context("retained prior physical member")?;
        let member=r.join(member);let member_id=security::identity(&member,false)?;
        let original=fs::read(&member)?;let mut changed=original[0]^1;
        let mut f=fs::OpenOptions::new().write(true).open(&member)?;f.write_all(&[changed])?;f.sync_all()?;drop(f);
        assert_eq!(security::identity(&member,false)?,member_id);
        let tampered=o.join("must-not-read-tampered-history.bin");
        assert!(read_third_owned(&owner,&key,&codec,"a.bin",&tampered,None).is_err());assert!(absent(&tampered).is_ok());
        changed=original[0];let mut f=fs::OpenOptions::new().write(true).open(&member)?;f.write_all(&[changed])?;f.sync_all()?;drop(f);
        assert_eq!(fs::read(&member)?,original);assert_eq!(security::identity(&member,false)?,member_id);
        assert_eq!(snapshot(&r,None)?,after_repo);
    }
    let wrong=o.join("never-fallback-second.bin");
    assert!(read_next_owned(&owner,&key,&codec,"a.bin",&wrong,None).is_err());assert!(absent(&wrong).is_ok());
    let output=o.join("third-cold.bin");
    // The independently authenticated cold read is valid with the original
    // local source absent, but an interrupted transaction cannot fall back.
    fs::remove_file(&source)?;
    let read=read_third_owned(&owner,&key,&codec,"a.bin",&output,None);
    if fault==0{let result=read?;assert_eq!(result["generation"],3);assert_eq!(result["status"],"cold_read_verified");assert_eq!(fs::read(&output)?,expected);}else{assert!(read.is_err());assert!(absent(&output).is_ok());}
    assert_eq!(snapshot(&r,None)?,after_repo);assert_eq!(snapshot(&s,Some(&owner))?,after_state);
    drop(owner);drop(key);drop(codec);
    assert_eq!(snapshot(&s,None)?,after_state);lease.verify()?;Ok(())
}
#[cfg(test)]
#[test] fn managed_streaming_v4_third_actual_commit_cold_and_no_fallback()->Result<()>{third_transaction_fixture(0)}
#[cfg(test)]
#[test] fn managed_streaming_v4_third_actual_interrupted_no_replay_or_fallback()->Result<()>{third_transaction_fixture(1)}
#[cfg(test)]
#[test] fn managed_streaming_v4_third_actual_lost_result_no_replay_or_fallback()->Result<()>{third_transaction_fixture(2)}
