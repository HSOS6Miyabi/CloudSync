//! Explicit fresh, single selected file V4 profile. No ordinary workspace
//! adoption, automatic sync, migration, CF registration or badge publication.
//! All mutations require explicit execute, local private NTFS and a sealed
//! profile pinned to its physical roots. First partial state is retained.
use super::*;
use crate::large_file_streaming_chunk::{ExternalChunkFormat,LargeSplitConfig};
use wps365_sdk::transform::{CompressModeV2,RcloneCrypt};
use zeroize::Zeroizing;
const PUBLIC:&str="v4-public.json";
const PROFILE:&str="v4-profile.sealed";
const JOURNAL:&str="journal";
const SCRATCH:&str="scratch";
const PROFILE_DOMAIN:&str="managed-v4-first-profile";
const REVISION:u64=1;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct PublicV4{version:u32,binding:Binding,repo_id:String,parameters:PublicParameters}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ProfileV4{version:u32,public:PublicV4,public_id:String,workspace:PathBuf,workspace_id:String,
    state:PathBuf,state_id:String,repository:PathBuf,repository_id:String,journal_id:String,scratch_id:String,
    selected:String,logical_id:String,route:StreamingRouteV4,transform:CombinedTransformSpec,content_key_tag:Option<String>}
fn path_allowed(path:&str)->bool{
    valid_path(path)&&path.is_ascii()&&!path.contains('/')&&path.len()<=64&&!crate::local_apply_contract::reserved(path)&&
        !path.to_ascii_lowercase().starts_with(".cloudsync")
}
fn disjoint(paths:&[&Path])->Result<()>{
    for(i,a)in paths.iter().enumerate(){for b in paths.iter().skip(i+1){ensure!(!a.starts_with(b)&&!b.starts_with(a),"V4 roots overlap");}}Ok(())
}
fn fresh_id()->Result<String>{let mut bytes=[0u8;32];getrandom::fill(&mut bytes).map_err(|e|anyhow::anyhow!("V4 repo random: {e}"))?;
    let id=blake3::Hash::from_bytes(bytes).to_hex().to_string();ensure!(id.bytes().any(|b|b!=b'0'),"V4 empty repo ID");Ok(id)}
fn logical_id(public:&PublicV4,path:&str)->String{hash(format!("CS/V4/first-selected/{}/{path}",public.repo_id).as_bytes())}
fn check_path_budget(state:&Path,repo:&Path,workspace:&Path,path:&str)->Result<()>{
    use std::os::windows::ffi::OsStrExt;
    let projection=repo.join("logical").join("a".repeat(64)).join(format!("{path}.rclone_chunk.999"));
    let staging=state.join(JOURNAL).join("p5").join(format!("op-{}","a".repeat(32))).join("staged").join("data-part-00001.receipt.json");
    for p in [projection,staging,workspace.join(path),state.join(PROFILE)]{
        ensure!(p.as_os_str().encode_wide().count()<=240,"V4 private path exceeds first-route budget");
    }Ok(())
}
fn master()->Result<Zeroizing<String>>{
    let value=Zeroizing::new(std::env::var("CLOUDSYNC_MANAGED_MASTER").map_err(|_|anyhow::anyhow!("V4 managed master required"))?);
    std::env::remove_var("CLOUDSYNC_MANAGED_MASTER");
    ensure!(!value.is_empty()&&value.len()<=1024,"V4 managed master shape");Ok(value)
}
struct ContentSecret{password:Zeroizing<String>,salt:Option<Zeroizing<String>>,crypt:RcloneCrypt}
impl ContentSecret{
    fn load(enabled:bool)->Result<Option<Self>>{
        if !enabled{return Ok(None)}
        let password=Zeroizing::new(std::env::var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD")
            .map_err(|_|anyhow::anyhow!("V4 explicit content password required"))?);
        std::env::remove_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD");
        let salt=std::env::var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT").ok().map(Zeroizing::new);
        std::env::remove_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT");
        ensure!(!password.is_empty()&&password.len()<=1024&&salt.as_ref().is_none_or(|s|s.len()<=1024),"V4 content secret shape");
        let crypt=RcloneCrypt::new(&password,salt.as_ref().map(|s|s.as_str()))?;
        Ok(Some(Self{password,salt,crypt}))
    }
    fn material(&self)->ContentKeyMaterial<'_>{ContentKeyMaterial::new(1,&self.crypt,&self.password,self.salt.as_ref().map(|s|s.as_str()))}
}
struct Owner{
    public:PublicV4,workspace:PathBuf,state:PathBuf,repository:PathBuf,selected:String,logical_id:String,
    workspace_id:String,state_id:String,workspace_lease:RootLease,state_lease:RootLease,
    public_blob:Blob,profile:Option<(ProfileV4,Blob)>,allow_init:bool,
}
impl Owner{
    fn current(&self)->Result<()>{
        self.workspace_lease.verify()?;self.state_lease.verify()?;self.public_blob.check(&self.state_lease)?;
        ensure!(security::identity(&self.workspace,true)?==self.workspace_id&&security::identity(&self.state,true)?==self.state_id,
            "V4 owner root changed");
        absent(&self.workspace.join(".cloudsync-managed-state"))?;
        if let Some((p,blob))=&self.profile{
            blob.check(&self.state_lease)?;
            ensure!(p.version==4&&p.public==self.public&&p.public_id==self.public_blob.id&&p.workspace==self.workspace&&
                p.workspace_id==self.workspace_id&&p.state==self.state&&p.state_id==self.state_id&&p.repository==self.repository&&
                p.repository_id==security::identity(&self.repository,true)?&&p.selected==self.selected&&p.logical_id==self.logical_id&&
                p.journal_id==security::identity(&self.state.join(JOURNAL),true)?&&p.scratch_id==security::identity(&self.state.join(SCRATCH),true)?,
                "V4 authenticated profile scope changed");
            exact_names(&self.state,&[PUBLIC,PROFILE,JOURNAL,SCRATCH])?;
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
fn open_owner(state:&Path,secret:&str)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    let state=security::existing_dir(state)?;let state_lease=RootLease::open(&state)?;
    exact_names(&state,&[PUBLIC,PROFILE,JOURNAL,SCRATCH])?;
    let(public_blob,bytes)=Blob::open(state.join(PUBLIC),&state_lease,8192)?;
    let public:PublicV4=serde_json::from_slice(&bytes)?;
    ensure!(public.version==4&&opaque(&public.repo_id)&&public.parameters.scheme==1&&public.parameters.key_version==1&&
        public.parameters.salt!=[0;32]&&public.binding==Binding::new("managed-local-v4",&public.repo_id,&public.repo_id)
            .map_err(|_|anyhow::anyhow!("V4 binding"))?,"V4 public identity");
    let key=CatalogKey::new(secret,&public.parameters,&public.binding,&public.repo_id)?;
    let codec=LargeChunkManifestCodecV4::new(secret,&public.parameters,&public.binding,&public.repo_id)?;
    let(blob,wire)=Blob::open(state.join(PROFILE),&state_lease,META_CAP)?;
    let profile:ProfileV4=key.open(PROFILE_DOMAIN,&public.repo_id,&wire)?;
    ensure!(profile.version==4&&profile.public==public&&profile.state==state&&path_allowed(&profile.selected)&&
        profile.logical_id==logical_id(&public,&profile.selected),"V4 authenticated profile shape");
    let split=profile.route.explicit()?;profile.transform.clone().validate()?;
    ensure!(matches!(split.part_bytes,4194304|8388608)&&split.threshold_bytes==split.part_bytes&&
        split.format==ExternalChunkFormat::rclone_default(None)&&profile.transform.compression_level==6&&
        profile.transform.key_version==profile.transform.encrypt.then_some(1)&&
        profile.content_key_tag.as_deref().is_some_and(opaque)==profile.transform.encrypt&&
        (profile.transform.encrypt||profile.content_key_tag.is_none()),"V4 fixed first profile recipe changed");
    disjoint(&[&profile.workspace,&state,&profile.repository])?;
    check_path_budget(&state,&profile.repository,&profile.workspace,&profile.selected)?;
    let workspace_lease=RootLease::open(&profile.workspace)?;
    let owner=Owner{public,workspace:profile.workspace.clone(),state,repository:profile.repository.clone(),selected:profile.selected.clone(),
        logical_id:profile.logical_id.clone(),workspace_id:profile.workspace_id.clone(),state_id:profile.state_id.clone(),
        workspace_lease,state_lease,public_blob,profile:Some((profile,blob)),allow_init:false};
    owner.current()?;Ok((owner,key,codec))
}
pub(crate) fn init(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&matches!(part,4194304|8388608),"V4 explicit first profile selection/part required");
    let secret=master()?;let content=ContentSecret::load(encrypt)?;let material=content.as_ref().map(ContentSecret::material);
    init_owned(state,workspace,repository,selected,compression,encrypt,part,execute,&secret,material.as_ref())
}
fn init_owned(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,encrypt:bool,part:u64,execute:bool,
    secret:&str,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&matches!(part,4194304|8388608)&&encrypt==material.is_some(),"V4 explicit first profile selection/part required");
    let compression=match compression{"off"=>CompressModeV2::Off,"gzip"=>CompressModeV2::Gzip,"zstd"=>CompressModeV2::Zstd,_=>anyhow::bail!("V4 compression choice")};
    let transform=CombinedTransformSpec::combined(compression,6,encrypt,encrypt.then_some(1));transform.clone().validate()?;
    let route=StreamingRouteV4::FreshLocalStreaming{split:LargeSplitConfig{format:ExternalChunkFormat::rclone_default(None),threshold_bytes:part,part_bytes:part}};
    let state=security::existing_dir(state)?;let workspace=security::existing_dir(workspace)?;let repository=security::new_path(repository)?;
    disjoint(&[&workspace,&state,&repository])?;check_path_budget(&state,&repository,&workspace,selected)?;
    let workspace_lease=RootLease::open(&workspace)?;let state_lease=RootLease::open(&state)?;
    exact_names(&state,&[])?;absent(&workspace.join(".cloudsync-managed-state"))?;
    let selected_file=workspace.join(selected);v4_resident_metadata(&security::ordinary(&selected_file,false)?)?;
    let repo_id=fresh_id()?;
    let binding=Binding::new("managed-local-v4",&repo_id,&repo_id).map_err(|_|anyhow::anyhow!("V4 binding"))?;
    let public=PublicV4{version:4,binding,repo_id,parameters:PublicParameters::generate(1)?};
    let key=CatalogKey::new(secret,&public.parameters,&public.binding,&public.repo_id)?;
    // First create is retained even if later initialization fails; no existing
    // state or repository is reused or erased on retry.
    let public_blob=Blob::create(state.join(PUBLIC),&state_lease,&serde_json::to_vec(&public)?)?;
    let workspace_id=security::identity(&workspace,true)?;let state_id=security::identity(&state,true)?;
    let logical_id=logical_id(&public,selected);
    let owner=Owner{public:public.clone(),workspace,state,repository,selected:selected.to_owned(),logical_id,
        workspace_id,state_id,workspace_lease,state_lease,public_blob,profile:None,allow_init:true};
    owner.current()?;
    security::create_private(&owner.state.join(JOURNAL))?;security::create_private(&owner.state.join(SCRATCH))?;
    let store=FirstStore::initialize(&owner.repository,public.binding.clone(),&public.repo_id,&owner,&route,REVISION)?;
    let profile=ProfileV4{version:4,public:public.clone(),public_id:owner.public_blob.id.clone(),workspace:owner.workspace.clone(),
        workspace_id:owner.workspace_id.clone(),state:owner.state.clone(),state_id:owner.state_id.clone(),repository:owner.repository.clone(),
        repository_id:store.root_id.clone(),journal_id:security::identity(&owner.state.join(JOURNAL),true)?,
        scratch_id:security::identity(&owner.state.join(SCRATCH),true)?,selected:owner.selected.clone(),logical_id:owner.logical_id.clone(),
        route,transform,content_key_tag:material.as_ref().map(|m|m.key_tag.clone())};
    let mut blob=Blob::create(owner.state.join(PROFILE),&owner.state_lease,&key.seal(PROFILE_DOMAIN,&public.repo_id,&profile)?)?;
    ensure!(key.open::<ProfileV4>(PROFILE_DOMAIN,&public.repo_id,&blob.read(&owner.state_lease)?)?==profile,"V4 initialized profile readback");
    store.guard()?;exact_names(&owner.state,&[PUBLIC,PROFILE,JOURNAL,SCRATCH])?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"fresh_initialized","generation":0,"selection_revision":REVISION,
        "automatic_sync":false,"baseline_observed":false,"explorer_badge_published":false}))
}
fn material_matches(p:&ProfileV4,material:Option<&ContentKeyMaterial<'_>>)->Result<()>{
    ensure!(p.content_key_tag==material.map(|m|m.key_tag.clone())&&p.transform.encrypt==material.is_some(),"V4 content key differs");Ok(())
}
pub(crate) fn put_first(state:&Path,path:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit first put required");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material);
    put_owned(&owner,&key,&codec,path,material.as_ref())
}
fn put_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");material_matches(p,material)?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let result=store.export_attach_selected_first(key,p.route.clone(),REVISION,&p.workspace,path,&p.logical_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),p.transform.clone(),material,codec,||owner.current(),0)?;
    let committed=result==FirstCommitV4::CommittedPhysicalHead;
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":if committed{"committed_baseline_observed"}else{"held_after_attempt"},
        "generation":if committed{Some(1)}else{None},"baseline_observed":committed,"automatic_sync":false,"explorer_badge_published":false}))
}
pub(crate) fn read_first(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(path),"V4 explicit first read required");let secret=master()?;
    let(owner,key,codec)=open_owner(state,&secret)?;let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material);
    read_owned(&owner,&key,&codec,path,output,material.as_ref())
}
fn read_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,path:&str,output:&Path,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let(p,_)=owner.profile.as_ref().context("V4 authenticated profile required")?;
    ensure!(path==p.selected,"V4 path not selected");material_matches(p,material)?;
    let output=security::new_path(output)?;let parent=output.parent().context("V4 output parent")?;
    disjoint(&[parent,&p.workspace,&p.state,&p.repository])?;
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
    let owned=base.join(format!("v4o-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
    security::create_private(&owned)?;let lease=RootLease::open(&owned)?;
    let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
    for p in [&w,&s,&o]{security::create_private(p)?;}
    let source=w.join("a.bin");let expected=vec![0x4bu8;4*1024*1024+17];
    let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&source)?;f.write_all(&expected)?;f.sync_all()?;drop(f);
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
