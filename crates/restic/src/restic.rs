//! Native encrypted, deduplicated Restic repository operations.
use cloudsync_store::remote_store::OpenStore;
use cloudsync_base::{exclusions::Rules,model::{self,Workspace},snapshot_policy::{Pending,Policy}};
use cloudsync_store::remote_store::{Config,Store};
use cloudsync_base::repository_reference::valid_repository_path;
pub use cloudsync_base::repository_reference::{FileVersion,Reference};
use anyhow::{ensure,Context,Result};
use rustic_core::{self as rc,BackupOptions,BytesList,CheckOptions,ConfigOptions,Credentials,FileType,Id,IndexedFullStatus,KeyOptions,LocalSource,LocalSourceFilterOptions,LocalSourceSaveOptions,OpenStatus,ReadBackend,ReadSource,ReadSourceEntry,ReadSourceOpen,Repository,RepositoryBackends,RepositoryOptions,SnapshotOptions,WriteBackend};
use rc::repofile::{Node,SnapshotFile};
use serde::{Serialize,Deserialize};
use std::{fs::{self,File},io::{Read,Write},path::{Path,PathBuf},sync::{Arc,Mutex,atomic::{AtomicBool,AtomicU64,Ordering}},time::{Duration,Instant}};

#[derive(Clone)]
struct Backend{
    store:Store,
    location:String,
    hash_algorithm:rc::RepositoryHashAlgorithm,
    // Hold the new snapshot until all source entries and readers have been
    // verified. Packs and indexes may be safely written before publication.
    pending:Option<Arc<Mutex<Option<(String,Vec<u8>)>>>>,
    remove_allowed:bool,
    health:Arc<restic_lock::Health>,
}
fn err(e:anyhow::Error)->Box<rc::RusticError>{
    // anyhow's normal boxed conversion preserves its backtrace allocation
    // but can erase a downcastable concrete root from std::error::Error.
    // Rustic's Error chain must expose the real typed wait, not text.
    let message=e.to_string();
    rc::RusticError::with_source(rc::ErrorKind::Backend,message,e.reallocate_into_boxed_dyn_error_without_backtrace())
}
fn object(t:FileType,id:&Id)->String{
    let hex=id.to_hex();
    match t{
        FileType::Config=>"config".into(),
        FileType::Pack=>format!("data/{}/{}",&hex.as_str()[..2],hex.as_str()),
        _=>format!("{}/{}",t.dirname(),hex.as_str()),
    }
}
impl ReadBackend for Backend{
    fn location(&self)->String{self.location.clone()}
    fn list_with_size(&self,t:FileType)->rc::RusticResult<Vec<(Id,u32)>>{
        (||->Result<_>{
            self.health.check()?;
            if t==FileType::Config{
                return match self.store.stat("config")?{
                    Some(s)=>{ensure!(s.file,"repository config is not a file");Ok(vec![(Id::default(),u32::try_from(s.size)?)])}
                    None=>Ok(Vec::new()),
                };
            }
            let mut out=Vec::new();
            let dirs=if t==FileType::Pack{(0..256).map(|i|format!("data/{i:02x}")).collect::<Vec<_>>()}else{vec![t.dirname().into()]};
            for dir in dirs{
                let prefix=format!("{dir}/");
                for (path,s) in self.store.list_with_stat(&dir)?{
                    let Some(name)=path.strip_prefix(&prefix)else{continue};
                    if name.contains('/'){continue}
                    let Ok(id)=name.parse::<Id>()else{continue};
                    if t==FileType::Pack&&object(t,&id)!=path{continue}
                    ensure!(s.file,"repository object is not a file");
                    out.push((id,u32::try_from(s.size)?));
                }
            }
            Ok(out)
        })().map_err(err)
    }
    fn read_full(&self,t:FileType,id:&Id)->rc::RusticResult<bytes::Bytes>{
        self.health.check().map_err(err)?;
        self.store.read_all(&object(t,id)).map(Into::into).map_err(err)
    }
    fn read_partial(&self,t:FileType,id:&Id,_:bool,offset:u32,len:u32)->rc::RusticResult<bytes::Bytes>{
        self.health.check().map_err(err)?;
        self.store.read(&object(t,id),offset.into(),len.into()).map(Into::into).map_err(err)
    }
    fn warmup_path(&self,t:FileType,id:&Id)->String{object(t,id)}
}
impl WriteBackend for Backend{
    fn create(&self)->rc::RusticResult<()>{
        (||->Result<()>{
            for d in ["keys","snapshots","index","locks","data"]{self.store.mkdir(d)?;}
            for i in 0..256{self.store.mkdir(&format!("data/{i:02x}"))?;}
            Ok(())
        })().map_err(err)
    }
    fn write_bytes(&self,t:FileType,id:&Id,_:bool,content:BytesList)->rc::RusticResult<()>{
        (||->Result<()>{
            self.health.check()?;
            let path=object(t,id);
            if t==FileType::Snapshot{
                if let Some(pending)=&self.pending{
                    let mut slot=pending.lock().map_err(|_|anyhow::anyhow!("snapshot publication unavailable"))?;
                    ensure!(slot.is_none(),"multiple snapshot publications in one backup");
                    ensure!(content.size()<=16*1024*1024,"snapshot metadata too large");
                    let mut b=Vec::with_capacity(content.size());
                    for part in content.slice(){b.extend_from_slice(part);}
                    *slot=Some((path,b));
                    return Ok(())
                }
            }
            // Rustic already owns immutable encrypted pack chunks in memory.
            // Send them to the destination publication boundary directly: a
            // full intermediate file in system TEMP would be redundant.
            self.store.publish_parts(&path,content.slice())
        })().map_err(err)
    }
    fn remove(&self,t:FileType,id:&Id,_:bool)->rc::RusticResult<()>{
        self.health.check().map_err(err)?;
        if !self.remove_allowed||matches!(t,FileType::Config|FileType::Key){
            return Err(rc::RusticError::new(rc::ErrorKind::Unsupported,"Repository deletion requires exclusive maintenance"));
        }
        self.store.delete_file(&object(t,id)).map_err(err)
    }
}
// Explicit release takes the claim before I/O, so an ambiguous result
// cannot trigger a second deletion from Drop.
enum OperationLock{Local(Option<File>),Remote(Option<repository_lock::RemoteAccess>)}
impl OperationLock{
    fn release_inner(&mut self)->Result<()>{
        match self{
            Self::Local(file)=>if let Some(file)=file.take(){fs2::FileExt::unlock(&file)?;},
            Self::Remote(access)=>if let Some(access)=access.take(){access.release()?;},
        }
        Ok(())
    }
    fn release(mut self)->Result<()>{self.release_inner()}
}
impl Drop for OperationLock{
    fn drop(&mut self){
        if let Err(error)=self.release_inner(){eprintln!("Repository access record retained: {error:#}");}
    }
}
fn operation_lock(store:&Store,exclusive:bool)->Result<Option<OperationLock>>{
    restic_lock::check_context()?;
    if matches!(store,Store::Local(_)){repository_lock(store,"operation.lock",exclusive)}
    else{Ok(Some(OperationLock::Remote(Some(repository_lock::RemoteAccess::acquire(store,exclusive)?))))}
}
fn repository_lock(store:&Store,name:&str,exclusive:bool)->Result<Option<OperationLock>>{
    let Store::Local(root)=store else{return Ok(None)};
    let directory=root.join("cloudsync");
    fs::create_dir_all(&directory)?;
    ensure!(!fs::symlink_metadata(&directory)?.file_type().is_symlink(),"invalid repository management directory");
    let path=directory.join(name);
    if let Ok(m)=fs::symlink_metadata(&path){ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid repository operation lock");}
    let file=fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
    if exclusive{fs2::FileExt::try_lock_exclusive(&file).context("repository is in use by another CloudSync process")?;}
    else{fs2::FileExt::try_lock_shared(&file).context("repository maintenance is in progress")?;}
    Ok(Some(OperationLock::Local(Some(file))))
}
/// Build capability, not evidence about an existing repository or its owner.
/// Both formats use the same authenticated per-repository algorithm routing;
/// a selected format can never be inferred from an object name or fallback.
pub const fn repository_format_writer_ready(format:cloudsync_store::remote_store::ResticRepositoryFormat)->bool{
    use cloudsync_store::remote_store::ResticRepositoryFormat::{NativeBlake3,ResticSha256};
    match format{NativeBlake3|ResticSha256=>true}
}
pub(crate) fn require_restic_family(config:&Config)->Result<()>{
    config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::Restic)?;
    let format=config.require_restic_repository_format()?;
    ensure!(repository_format_writer_ready(format),"selected Restic repository format is not qualified; no fallback");
    Ok(())
}
pub(crate) fn require_restic_password(config:&Config,password:&str)->Result<()>{
    require_restic_family(config)?;
    ensure!(!password.is_empty(),"native Restic repository password must not be empty");
    Ok(())
}
/// A repository that has proven the standard Restic format. Only
/// `prove_standard_format` creates it.
pub struct StandardFormatProof{destination:String,repository:String,trust:Option<String>}
impl StandardFormatProof{
    pub(crate) fn require(&self,config:&Config)->Result<()>{
        ensure!(config.require_restic_repository_format()?==cloudsync_store::remote_store::ResticRepositoryFormat::ResticSha256
            &&config.destination_fingerprint()?==self.destination,"the format proof belongs to another repository");
        ensure!(model::valid_hash(&self.repository),"authenticated Restic repository ID unavailable");
        Ok(())
    }
    /// Old family rows identified a destination, not an immutable repository.
    /// Only independent prior durable repository-ID evidence of this exact
    /// locked workspace can authorize moving its existing registration scope.
    pub(crate) fn require_original_repository(&self,w:&Workspace,config:&Config)->Result<()>{
        self.require(config)?;w.require_exclusive_owner()?;w.verify()?;
        let mut known=backup_profile::verify_legacy_backup_binding(w,config,&self.repository,self.trust.as_deref())?;
        let path=w.state.join("restic-workspace.db");
        match fs::symlink_metadata(&path){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
            Ok(_)=>{
                use rusqlite::OptionalExtension;
                // Existing root-bound index only. Never initialize, repair or
                // infer an old mounted repository from current remote data.
                let db=cloudsync_engine::index::Index::open_shared_readonly(&path,w)?;
                let binding=db.with_shared_snapshot(w,|index|{
                    ensure!(!index.db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key IN ('restic_refresh_pending','restic_publish_pending'))",[],|r|r.get::<_,bool>(0))?,"previous Restic mount has unresolved evidence");
                    let read=|key:&str|->Result<Option<String>>{Ok(index.db.query_row("SELECT value FROM meta WHERE key=?1",[key],|r|r.get(0)).optional()?)};
                    let raw=read("restic_binding")?;let trust=read("restic_ca_trust")?;
                    let Some(raw)=raw else{ensure!(trust.is_none(),"legacy mounted trust has no repository binding");return Ok(None)};
                    let (repository,label):(String,String)=serde_json::from_str(&raw)?;
                    ensure!(model::valid_hash(&repository)&&!label.is_empty()&&label.len()<=256
                        &&serde_json::to_string(&(&repository,&label))?==raw,"invalid durable prior mounted repository binding");
                    ensure!(trust.as_deref()==self.trust.as_deref(),"prior mounted repository trust differs; explicit revalidation required");
                    Ok(Some(repository))
                })?;
                if let Some(prior)=binding{ensure!(prior==self.repository,"legacy mounted repository ID changed");known=true;}
            }
        }
        ensure!(known,"legacy registered Restic repository ID is unproven; retain prior registration and establish its original identity explicitly (a new workspace may be connected separately)");
        w.verify()?;Ok(())
    }
}
/// Persist the exact authenticated mounted repository ID using the existing
/// root-bound Index transaction. Registration repair never creates this row.
/// Ordinary mounted startup already writes the same fields.
pub(crate) fn persist_mounted_repository_binding(db:&cloudsync_engine::index::Index,repository:&str,label:&str,trust:Option<(&str,bool)>,previous_binding:Option<&str>)->Result<()>{
    let binding=serde_json::to_string(&(repository,label))?;
    ensure!(previous_binding.is_none_or(|v|v==binding),"workspace belongs to a different repository or label");
    let recorded=db.db.unchecked_transaction()?;
    recorded.execute("INSERT OR IGNORE INTO meta VALUES('restic_binding',?1)",[binding])?;
    if let Some((marker,_))=trust{recorded.execute("INSERT OR IGNORE INTO meta VALUES('restic_ca_trust',?1)",[marker])?;}
    recorded.commit()?;Ok(())
}
/// Opens an existing repository with the standard engine, read-only and before
/// any lock. Its authenticated configuration names every other format, and the
/// engine refuses those, so success is the proof. Nothing is created.
pub fn prove_standard_format(config:&Config,password:&str)->Result<StandardFormatProof>{
    require_restic_password(config,password)?;
    ensure!(config.require_restic_repository_format()?==cloudsync_store::remote_store::ResticRepositoryFormat::ResticSha256,"standard Restic format required; no fallback");
    let destination=config.destination_fingerprint()?;
    let proof=cloudsync_store::remote_store::inspect_existing_store(config,|store|{
        let repository=backup_identity_read(config,store,password)?;
        let trust=store.tls_trust_binding().map(|(marker,_)|marker.to_owned());
        Ok(StandardFormatProof{destination,repository,trust})
    })?;
    proof.require(config)?;Ok(proof)
}
/// CLI workspace admission is distinct from authenticated standalone
/// repository administration. The existing proof is read-only; a writer must
/// re-prove the same registered owner and family with the exclusive Workspace.
pub struct RegisteredWorkspaceRoute(cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute);
impl RegisteredWorkspaceRoute{
    pub fn preflight(profile:&str,root:&Path,state:&Path,config:&Config,password:&str,cloud:bool,enroll:bool)->Result<Self>{
        Self::preflight_in(cloudsync_engine::workspaces::Registry::user()?,profile,root,state,config,password,cloud,enroll)
    }
    fn preflight_in(registry:cloudsync_engine::workspaces::Registry,profile:&str,root:&Path,state:&Path,config:&Config,password:&str,cloud:bool,enroll:bool)->Result<Self>{
        require_restic_password(config,password)?;
        if !enroll{Self::record_proven_format(&registry,profile,root,state,config,password)?;}
        Ok(Self(cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_in(
            registry,profile,root,state,"restic",cloud,cloudsync_base::processor_family::ProcessorFamily::Restic,config,enroll)?))
    }
    /// A workspace registered before the repository format was recorded. The
    /// repository has to prove it here, even if the configuration names it.
    fn record_proven_format(registry:&cloudsync_engine::workspaces::Registry,profile:&str,root:&Path,state:&Path,config:&Config,password:&str)->Result<()>{
        if !cloudsync_engine::processor_family_gate::restic_scope_lacks_format(registry,profile,root,state,config)?{return Ok(())}
        cloudsync_engine::processor_family_gate::add_proven_format_to_restic_scope(registry,profile,root,state,config,|workspace|
            prove_standard_format(config,password)?.require_original_repository(workspace,config))
            .context("legacy Restic registration migration requires the actual original repository ID and authenticated standard format; no scope changed on failed proof")
    }
    pub(super) fn open(self,config:&Config,password:&str)->Result<Workspace>{
        Ok(self.open_verified(config,password)?.0)
    }
    pub(super) fn open_verified(self,config:&Config,password:&str)->Result<(Workspace,cloudsync_engine::processor_family_gate::VerifiedProcessorFamily)>{
        require_restic_password(config,password)?;
        let (w,verified)=self.0.open(config)?;
        verified.restic()?.require_native_password(password)?;
        Ok((w,verified))
    }
    pub fn preflight_mount_transition(profile:&str,root:&Path,state:&Path,config:&Config,password:&str)->Result<Self>{
        require_restic_password(config,password)?;
        let registry=cloudsync_engine::workspaces::Registry::user()?;
        Self::record_proven_format(&registry,profile,root,state,config,password)?;
        Ok(Self(cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_runtime_transition_in(
            registry,profile,root,state,"restic",cloudsync_base::processor_family::ProcessorFamily::Restic,config,true)?))
    }
    pub(super) fn open_mount_transition(self,config:&Config,password:&str)->Result<(Workspace,cloudsync_engine::processor_family_gate::VerifiedProcessorFamily,cloudsync_engine::processor_family_gate::RuntimeModeTransition)>{
        require_restic_password(config,password)?;
        let (w,verified,transition)=self.0.open_for_runtime_transition(config,true)?;
        verified.restic()?.require_native_password(password)?;Ok((w,verified,transition))
    }
}
fn repository_algorithm(config:&Config)->Result<rc::RepositoryHashAlgorithm>{
    Ok(match config.require_restic_repository_format()?{
        cloudsync_store::remote_store::ResticRepositoryFormat::ResticSha256=>rc::RepositoryHashAlgorithm::Sha256,
        cloudsync_store::remote_store::ResticRepositoryFormat::NativeBlake3=>rc::RepositoryHashAlgorithm::Blake3,
    })
}
fn backend(config:&Config,store:Store)->Result<Backend>{
    require_restic_family(config)?;
    Ok(Backend{store,location:format!("cloudsync:{}",config.fingerprint()?),hash_algorithm:repository_algorithm(config)?,pending:None,remove_allowed:false,health:restic_lock::Health::new()})
}
fn repository(be:Backend,cache:Option<&Path>)->Result<Repository<()>>{
    let algorithm=be.hash_algorithm;
    let backends=RepositoryBackends::new(Arc::new(be),None);
    let mut opts=RepositoryOptions::default();
    // Optional isolation of rustic_core's synchronous payload cache.
    // Keep the separate node catalog and publication records intact.
    if std::env::var_os("CLOUDSYNC_RESTIC_NO_CACHE").as_deref()==Some(std::ffi::OsStr::new("1")){
        opts.no_cache=true;
        opts.cache_dir=None;
    }else{
        opts.cache_dir=cache.map(Path::to_path_buf);
    }
    Ok(Repository::new_for_hash_algorithm(&opts,&backends,algorithm)?)
}
fn credentials(password:&str)->Result<Credentials>{
    ensure!(!password.is_empty(),"repository password must not be empty");
    Ok(Credentials::password(password))
}
fn require_empty_repository_destination(store:&Store)->Result<()>{
    let items=store.list("")?;
    if items.is_empty(){return Ok(())}
    let empty=if matches!(&store,Store::Local(_)){
        items.iter().all(|p|p=="cloudsync")&&store.list("cloudsync")?.iter().all(|p|p=="cloudsync/operation.lock"||p=="cloudsync/writer.lock")
    }else{
        let management=store.list("cloudsync")?;
        items.iter().all(|p|p=="cloudsync")&&management.iter().all(|p|p=="cloudsync/maintenance.json"||p=="cloudsync/coordination.lock")&&
            (!management.iter().any(|p|p=="cloudsync/coordination.lock")||store.list("cloudsync/coordination.lock")?.is_empty())
    };
    ensure!(empty,"repository initialization requires an empty destination");Ok(())
}
pub fn init(config:&Config,password:&str)->Result<()>{
    require_restic_password(config,password)?;
    restic_lock::check_context()?;
    let store=config.open()?;
    require_empty_repository_destination(&store)?;
    let _lock=operation_lock(&store,true)?;
    require_empty_repository_destination(&store)?;
    let repo=repository(backend(config,store)?,None)?;
    let mut opts=ConfigOptions::default();opts.set_version=Some(2);
    // Native compression is a repository creation setting, not a Store
    // transport codec or a request to rewrite existing repository metadata.
    opts.set_compression=config.restic_native_compression;
    repo.init(&credentials(password)?,&KeyOptions::default(),&opts)?;
    Ok(())
}
/// `init`, then the repository key under a cheap password derivation. Every opening
/// reads the cost from the key file, and a test that opens a repository twenty times
/// would otherwise spend its time there. `init` itself keeps the real cost.
#[cfg(test)]
pub(crate) fn init_with_cheap_key(config:&Config,password:&str)->Result<()>{
    use base64::{engine::general_purpose::STANDARD,Engine};
    init(config,password)?;
    let keys=Path::new(&config.options["root"]).join("keys");
    let old=fs::read_dir(&keys)?.next().context("repository key missing")??.path();
    let mut file:serde_json::Value=serde_json::from_slice(&fs::read(&old)?)?;
    let bytes=|file:&serde_json::Value,name:&str|->Result<Vec<u8>>{Ok(STANDARD.decode(file[name].as_str().context("key file field")?)?)};
    let salt=bytes(&file,"salt")?;
    let wrapper=|n:u64|->Result<crypto::Key>{
        let mut raw=[0u8;64];
        scrypt::scrypt(password.as_bytes(),&salt,&scrypt::Params::new(n.ilog2() as u8,8,1)?,&mut raw)?;
        let mut key=rc::repofile::MasterKey::new();
        key.encrypt=raw[..32].to_vec();key.mac.k=raw[32..48].to_vec();key.mac.r=raw[48..].to_vec();
        crypto::Key::new(key)
    };
    const CHEAP:u64=1<<4;
    let master=wrapper(file["N"].as_u64().context("key file cost")?)?.decrypt(&bytes(&file,"data")?)?;
    file["data"]=STANDARD.encode(wrapper(CHEAP)?.encrypt(&master)?).into();file["N"]=CHEAP.into();
    let file=serde_json::to_vec(&file)?;
    let name:String=<protocol_digest::Sha256 as protocol_digest::Digest>::digest(&file).iter().map(|b|format!("{b:02x}")).collect();
    fs::write(keys.join(name),file)?;fs::remove_file(old)?;Ok(())
}
type RepositoryLocks=restic_lock::Lock;
struct CachedCredentials(Credentials);
impl CachedCredentials{
    fn new(key:rc::repofile::MasterKey)->Self{Self(Credentials::Masterkey(key))}
}
impl Drop for CachedCredentials{
    fn drop(&mut self){
        use zeroize::Zeroize;
        if let Credentials::Masterkey(key)=&mut self.0{key.encrypt.zeroize();key.mac.k.zeroize();key.mac.r.zeroize();}
    }
}
fn open(config:&Config,password:&str,cache:Option<&Path>)->Result<(Repository<OpenStatus>,RepositoryLocks)>{
    open_credentials(config,&credentials(password)?,cache)
}
fn open_credentials(config:&Config,credentials:&Credentials,cache:Option<&Path>)->Result<(Repository<OpenStatus>,RepositoryLocks)>{
    require_restic_family(config)?;
    restic_lock::check_context()?;
    open_credentials_on_store(config,config.open()?,credentials,cache)
}
fn open_credentials_on_store(config:&Config,store:Store,credentials:&Credentials,cache:Option<&Path>)->Result<(Repository<OpenStatus>,RepositoryLocks)>{
    require_restic_family(config)?;
    let be=backend(config,store.clone())?;let health=be.health.clone();
    let repo=repository(be,cache)?.open(credentials)?;
    let lock=operation_lock(&store,false)?;
    repo.verify_current_config()?;
    let native=restic_lock::Lock::acquire_with(store,repo.key(),repo.repository_hash_algorithm(),false,health,lock,None)?;
    Ok((repo,native))
}
/// Authenticated native repository settings; never inferred from requested
/// initialization settings. None is native default, zero is disabled.
#[derive(Clone,Debug,Serialize)]
pub struct NativeRepositoryInfo{
    pub repository:String,
    pub version:u32,
    pub compression:Option<i32>,
    pub repository_format:cloudsync_store::remote_store::ResticRepositoryFormat,
}
fn native_repository_info(config:&rc::repofile::ConfigFile,algorithm:rc::RepositoryHashAlgorithm)->NativeRepositoryInfo{
    NativeRepositoryInfo{repository:config.id.to_hex().as_str().to_owned(),
        version:config.version,compression:config.compression,repository_format:match algorithm{
            rc::RepositoryHashAlgorithm::Sha256=>cloudsync_store::remote_store::ResticRepositoryFormat::ResticSha256,
            rc::RepositoryHashAlgorithm::Blake3=>cloudsync_store::remote_store::ResticRepositoryFormat::NativeBlake3,
        }}
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Snapshot{
    pub id:String,pub time:String,pub hostname:String,pub label:String,pub paths:Vec<String>,
    pub added_bytes:Option<u64>,
    #[serde(default,skip_serializing_if="Option::is_none")]pub changed_paths:Option<Vec<String>>,
    /// Present if files were on hold: says that the snapshot is incomplete and names them.
    #[serde(default,skip_serializing_if="Option::is_none")]pub description:Option<String>,
}
fn snapshot(s:&SnapshotFile)->Snapshot{
    Snapshot{id:s.id.to_hex().as_str().into(),time:s.time.to_string(),hostname:s.hostname.clone(),label:s.label.clone(),paths:s.paths.iter().cloned().collect(),
        added_bytes:s.summary.as_ref().map(|v|v.data_added_packed),changed_paths:None,description:s.description.clone()}
}
pub fn snapshots(config:&Config,password:&str)->Result<Vec<Snapshot>>{
    let (repo,_lock)=open(config,password,None)?;
    let mut snaps=repo.get_all_snapshots()?;
    snaps.sort_by(|a,b|b.time.cmp(&a.time).then_with(||b.id.cmp(&a.id)));
    Ok(snaps.iter().map(snapshot).collect())
}

fn content_id(node:&Node)->Result<String>{
    Ok(model::digest(&serde_json::to_vec(&(node.node_type.clone(),&node.content,&node.subtree))?))
}
fn version(s:&SnapshotFile,p:&str,node:&Node)->Result<FileVersion>{
    Ok(FileVersion{path:p.into(),snapshot:s.id.to_hex().as_str().into(),time:s.time.to_string(),hostname:s.hostname.clone(),
        kind:node.node_type.to_string(),size:node.meta.size,content_id:content_id(node)?,
        modified:node.meta.mtime.and_then(|t|u64::try_from(t.as_nanosecond()).ok()).unwrap_or(0)})
}
pub type SharedSession=Arc<Mutex<Session>>;
fn snapshot_path(p:&str)->Result<&str>{
    let p=p.strip_prefix('/').unwrap_or(p);
    ensure!(p.is_empty()||valid_repository_path(p),"invalid repository path");
    Ok(p)
}
pub struct Session{repo:Repository<IndexedFullStatus>,store:Store,destination:String,nodes:Mutex<std::collections::HashMap<(String,String),Node>>,catalog:Option<Mutex<rusqlite::Connection>>,_operation_lock:RepositoryLocks}
impl Session{
    /// Start ordered cleanup immediately. Dropping the returned future
    /// only stops waiting for its result.
    pub fn close(self)->impl std::future::Future<Output=Result<()>>{
        let Session{repo,store,destination,nodes,catalog,_operation_lock}=self;
        drop((repo,store,destination,nodes,catalog));
        _operation_lock.close()
    }
    pub fn open(config:&Config,password:&str,cache:Option<&Path>)->Result<Self>{
    require_restic_password(config,password)?;
        restic_lock::check_context()?;
        Self::open_on_store(config,config.open()?,password,cache)
    }
    pub(crate) fn open_on_store(config:&Config,store:Store,password:&str,cache:Option<&Path>)->Result<Self>{
    require_restic_password(config,password)?;
        Self::with_store(config,store,&credentials(password)?,cache)
    }
    pub fn reopen(session:&SharedSession,config:&Config,cache:Option<&Path>)->Result<Self>{
    require_restic_family(config)?;
        let (credentials,expected,destination,trust,algorithm)={
            let session=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
            (CachedCredentials::new(session.repo.key()),session.repository_id(),session.destination.clone(),session.store.tls_trust_binding().map(|(marker,explicit)|(marker.to_owned(),explicit)),session.repo.repository_hash_algorithm())
        };
        ensure!(config.destination_fingerprint()?==destination&&repository_algorithm(config)?==algorithm,"repository destination or format changed");
        restic_lock::check_context()?;
        let store=config.open()?;
        ensure!(store.tls_trust_binding()==trust.as_ref().map(|(marker,explicit)|(marker.as_str(),*explicit)),"repository certificate trust has changed; explicit revalidation is required");
        let next=Self::with_store(config,store,&credentials.0,cache)?;
        ensure!(next.repository_id()==expected,"repository replaced");
        Ok(next)
    }
    fn with_store(config:&Config,store:Store,credentials:&Credentials,cache:Option<&Path>)->Result<Self>{
    require_restic_family(config)?;
        let destination=config.destination_fingerprint()?;
        // Same Store clone shares the exact immutable certificate snapshot for
        // repository backend, locks, reads and later Session verification.
        let (repo,lock)=open_credentials_on_store(config,store.clone(),credentials,cache)?;
        let repo=repo.to_indexed()?;
        let catalog=if let Some(dir)=cache{
            fs::create_dir_all(dir)?;
            let path=dir.join(format!("nodes-{}.sqlite",repo.config().id.to_hex().as_str()));
            let db=rusqlite::Connection::open(path)?;
            db.busy_timeout(Duration::from_secs(10))?;
            db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=NORMAL;PRAGMA cache_size=-16384;
                CREATE TABLE IF NOT EXISTS nodes(snapshot TEXT NOT NULL,path TEXT NOT NULL,node TEXT NOT NULL,PRIMARY KEY(snapshot,path)) WITHOUT ROWID;")?;
            Some(Mutex::new(db))
        }else{None};
        Ok(Self{repo,store,destination,nodes:Mutex::new(std::collections::HashMap::new()),catalog,_operation_lock:lock})
    }
    fn node(&self,s:&SnapshotFile,p:&str)->Result<Option<Node>>{
        let p=snapshot_path(p)?;
        if p.is_empty(){return Ok(Some(self.repo.node_from_snapshot_and_path(s,"")?));}
        let mut tree=s.tree;
        let mut parts=p.split('/').peekable();
        while let Some(part)=parts.next(){
            let dir=self.repo.get_tree(&tree)?;
            let Some(node)=dir.nodes.into_iter().find(|n|&*n.name()==std::ffi::OsStr::new(part))else{return Ok(None)};
            if parts.peek().is_none(){return Ok(Some(node))}
            match node.subtree{Some(id)=>tree=id,None=>return Ok(None)}
        }
        Ok(None)
    }
    pub fn repository_id(&self)->String{self.repo.config().id.to_hex().as_str().to_owned()}
    pub fn native_repository_info(&self)->NativeRepositoryInfo{native_repository_info(self.repo.config(),self.repo.repository_hash_algorithm())}
    pub fn latest(&self,label:&str)->Result<Option<String>>{
        let snaps=self.repo.get_matching_snapshots(|s|s.label==label)?;
        Ok(snaps.into_iter().max_by(|a,b|a.time.cmp(&b.time).then_with(||a.id.cmp(&b.id))).map(|s|s.id.to_hex().as_str().to_owned()))
    }
    pub fn resolve(&self,id:&str)->Result<String>{
        Ok(self.repo.get_snapshot_from_str(id,|_|true)?.id.to_hex().as_str().to_owned())
    }
    pub fn reference_node(&self,r:&Reference)->Result<Node>{
        r.validate()?;ensure!(r.repository==self.repository_id(),"placeholder belongs to another repository");
        let key=(r.snapshot.clone(),r.path.clone());
        let cached=self.nodes.lock().map_err(|_|anyhow::anyhow!("repository cache unavailable"))?.get(&key).cloned();
        let cached=if cached.is_some(){cached}else if let Some(db)=&self.catalog{
            use rusqlite::OptionalExtension;
            let db=db.lock().map_err(|_|anyhow::anyhow!("repository metadata index unavailable"))?;
            let s:Option<String>=db.prepare_cached("SELECT node FROM nodes WHERE snapshot=?1 AND path=?2")?
                .query_row(rusqlite::params![r.snapshot,r.path],|row|row.get(0)).optional()?;
            s.map(|s|serde_json::from_str::<Node>(&s)).transpose()?
        }else{None};
        let n=if let Some(n)=cached{n}else{
            let s=self.repo.get_snapshot_from_str(&r.snapshot,|_|true)?;
            let n=self.node(&s,&r.path)?.context("referenced file no longer exists")?;
            // Bound memory use independently of the number of files in the workspace.
            if n.content.as_ref().map_or(0,|v|v.len())<=4096{
                let mut nodes=self.nodes.lock().map_err(|_|anyhow::anyhow!("repository cache unavailable"))?;
                if nodes.len()>=256{nodes.clear();}
                nodes.insert(key,n.clone());
            }
            n
        };
        ensure!(n.is_file()&&n.meta.size==r.size&&content_id(&n)?==r.content_id,"repository reference mismatch");
        Ok(n)
    }
    pub fn read_reference(&self,r:&Reference,offset:u64,len:usize)->Result<Vec<u8>>{
        ensure!(len<=16*1024*1024&&offset.checked_add(len as u64).is_some_and(|end|end<=r.size),"invalid referenced range");
        let n=self.reference_node(r)?;
        let f=self.repo.open_file(&n)?;
        let b=self.repo.read_file_at(&f,usize::try_from(offset)?,len)?;
        ensure!(b.len()==len,"short referenced read");Ok(b.to_vec())
    }
    pub fn snapshot_available(&self,r:&Reference)->Result<()>{
        r.validate()?;
        ensure!(r.repository==self.repository_id(),"placeholder belongs to another repository");
        ensure!(self.store.stat(&format!("snapshots/{}",r.snapshot))?.is_some_and(|s|s.file),"referenced snapshot is missing");
        Ok(())
    }
    pub fn verification_plan(&self,r:&Reference)->Result<VerificationPlan>{
        let n=self.reference_node(r)?;
        let mut chunks=Vec::new();let mut size=0u64;
        for id in n.content.as_deref().unwrap_or(&[]){
            let len=self.repo.get_index_entry(id)?.data_length();
            size=size.checked_add(u64::from(len)).context("file length overflow")?;
            chunks.push((id.to_hex().as_str().to_owned(),len));
        }
        ensure!(size==r.size,"repository data lengths do not match file metadata");
        Ok(VerificationPlan{size,chunks,algorithm:self.repo.repository_hash_algorithm()})
    }
    pub fn verify_local(&self,r:&Reference,path:&Path)->Result<bool>{self.verification_plan(r)?.verify(path)}
    fn is_empty(&self,id:&str)->Result<bool>{
        let s=self.repo.get_snapshot_from_str(id,|_|true)?;
        Ok(self.repo.get_tree(&s.tree)?.nodes.is_empty())
    }
    /// Enumerate the repository namespace and metadata without opening file data.
    pub fn tree(&self,id:&str,root:&str,mut visit:impl FnMut(FileVersion)->Result<()>)->Result<()>{
        self.walk_nodes(id,root,|version,_|visit(version))
    }
    fn walk_nodes(&self,id:&str,root:&str,mut visit:impl FnMut(FileVersion,Node)->Result<()>)->Result<()>{
        let s=self.repo.get_snapshot_from_str(id,|_|true)?;
        let snapshot=s.id.to_hex().as_str().to_owned();
        let mut db=if let Some(catalog)=&self.catalog{Some(catalog.lock().map_err(|_|anyhow::anyhow!("repository metadata index unavailable"))?)}else{None};
        let tx=db.as_mut().map(|db|db.transaction()).transpose()?;
        if let Some(tx)=&tx{tx.execute("DELETE FROM nodes WHERE snapshot<>?1",[&snapshot])?;}
        let root=snapshot_path(root)?;
        let n=self.node(&s,root)?.context("snapshot path does not exist")?;
        if !n.is_dir(){return visit(version(&s,root,&n)?,n)}
        // Traverse the stored tree names directly so a POSIX backslash or
        // Windows-reserved name is not interpreted by the host path parser.
        let subtree=n.subtree.context("snapshot directory has no tree")?;
        let mut stack=vec![(root.to_owned(),self.repo.get_tree(&subtree)?.nodes.into_iter())];
        while let Some((parent,children))=stack.last_mut(){
            let Some(n)=children.next()else{stack.pop();continue};
            let part=n.name().to_str().context("non-Unicode snapshot name")?.to_owned();
            ensure!(!part.contains('/')&&valid_repository_path(&part),"unsupported snapshot name");
            let name=if parent.is_empty(){part}else{format!("{parent}/{part}")};
            ensure!(valid_repository_path(&name),"unsupported snapshot path");
            let child=if n.is_dir(){Some(n.subtree.context("snapshot directory has no tree")?)}else{None};
            if let Some(tx)=&tx{
                tx.prepare_cached("INSERT INTO nodes VALUES(?1,?2,?3) ON CONFLICT(snapshot,path) DO UPDATE SET node=excluded.node")?
                    .execute(rusqlite::params![snapshot,name,serde_json::to_string(&n)?])?;
            }
            visit(version(&s,&name,&n)?,n)?;
            if let Some(id)=child{stack.push((name,self.repo.get_tree(&id)?.nodes.into_iter()));}
        }
        if let Some(tx)=tx{tx.commit()?;}
        Ok(())
    }
    pub fn history(&self,p:&str,label:Option<&str>)->Result<Vec<FileVersion>>{
        let p=snapshot_path(p)?;ensure!(!p.is_empty(),"file history requires a path");
        let mut snaps=self.repo.get_matching_snapshots(|s|label.is_none_or(|v|s.label==v))?;
        snaps.sort_by(|a,b|b.time.cmp(&a.time).then_with(||b.id.cmp(&a.id)));
        let mut out=Vec::new();
        for s in snaps{if let Some(n)=self.node(&s,p)?{out.push(version(&s,p,&n)?);}}
        Ok(out)
    }
    /// Resolve an immutable version and read only the requested content range.
    pub fn read_range(&self,id:&str,p:&str,offset:u64,len:usize)->Result<Vec<u8>>{
        ensure!(len<=16*1024*1024,"file range too large");
        let s=self.repo.get_snapshot_from_str(id,|_|true)?;
        let node=self.node(&s,p)?.context("file version no longer exists")?;
        ensure!(node.is_file(),"snapshot path is not a file");
        ensure!(offset.checked_add(len as u64).is_some_and(|end|end<=node.meta.size),"file range out of bounds");
        let f=self.repo.open_file(&node)?;
        let bytes=self.repo.read_file_at(&f,usize::try_from(offset)?,len)?;
        ensure!(bytes.len()==len,"incomplete repository file read");
        Ok(bytes.to_vec())
    }
    /// Export a version into a new local file without overwriting existing data.
    pub fn export(&self,id:&str,p:&str,destination:&Path)->Result<()>{
        let s=self.repo.get_snapshot_from_str(id,|_|true)?;
        let n=self.node(&s,p)?.context("file version no longer exists")?;
        ensure!(n.is_file(),"snapshot path is not a file");
        let parent=destination.parent().filter(|p|!p.as_os_str().is_empty()).unwrap_or_else(||Path::new("."));
        let tmp=tempfile::NamedTempFile::new_in(parent)?;
        let mut output=cloudsync_transfer_io::file::Writer::new(tmp.as_file(),0)?;
        let f=self.repo.open_file(&n)?;
        let mut offset=0u64;
        while offset<n.meta.size{
            let len=(n.meta.size-offset).min(4*1024*1024) as usize;
            let b=self.repo.read_file_at(&f,usize::try_from(offset)?,len)?;
            ensure!(b.len()==len,"incomplete repository file read");
            output.write_all(&b)?;offset+=len as u64;
        }
        drop(output);
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(destination).map_err(|e|e.error)?;
        model::sync_dir(parent)?;
        Ok(())
    }
}
#[cfg(windows)]
impl cloudsync_engine::cloud::RepositoryReader for Session{
    fn read_reference(&self,r:&Reference,offset:u64,len:usize)->Result<Vec<u8>>{self.read_reference(r,offset,len)}
    fn verification(&self,r:&Reference)->Result<Box<dyn Fn(&Path)->Result<bool>>>{let plan=self.verification_plan(r)?;Ok(Box::new(move|p|plan.verify(p)))}
    fn available(&self,r:&Reference)->Result<()>{self.snapshot_available(r)?;self.reference_node(r).map(|_|())}
}
pub struct VerificationPlan{size:u64,chunks:Vec<(String,u32)>,algorithm:rc::RepositoryHashAlgorithm}
impl VerificationPlan{
    pub fn verify(&self,path:&Path)->Result<bool>{
        let file=File::open(path)?;
        if file.metadata()?.len()!=self.size{return Ok(false)}
        let mut file=cloudsync_transfer_io::file::Reader::new(&file,0)?;
        let mut buf=vec![0u8;1024*1024];
        for (id,len) in &self.chunks{
            let mut left=*len as usize;let mut hash=self.algorithm.streaming();
            while left>0{
                let n=left.min(buf.len());file.read_exact(&mut buf[..n])?;hash.update(&buf[..n]);left-=n;
            }
            if hash.finalize().to_hex().as_str()!=id.as_str(){return Ok(false)}
        }
        let mut extra=[0u8;1];Ok(file.read(&mut extra)?==0)
    }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
pub struct Retention{pub hourly:i32,pub daily:i32,pub weekly:i32,pub monthly:i32,pub last:i32}
impl Default for Retention{fn default()->Self{Self{hourly:24,daily:30,weekly:12,monthly:12,last:1}}}
#[derive(Serialize)]
pub struct RetentionDecision{pub id:String,pub time:String,pub label:String,pub keep:bool,pub reasons:Vec<String>}
#[derive(Serialize)]
pub struct MaintenanceReport{
    pub snapshots:Vec<RetentionDecision>,pub protected_snapshots:usize,pub repository_bytes:u64,
    pub unused_pack_bytes:u64,pub applied:bool,
}
fn protected_snapshots(store:&Store,repo_id:&str)->Result<std::collections::BTreeSet<String>>{
    let mut protected=std::collections::BTreeSet::new();
    for path in store.list("cloudsync/refs")?{
        ensure!(path.starts_with("cloudsync/refs/")&&path.ends_with(".json"),"unrecognized repository reference manifest");
        let bytes=store.read_all(&path)?;
        ensure!(bytes.len()<=16*1024*1024,"repository reference manifest too large");
        let v:serde_json::Value=serde_json::from_slice(&bytes)?;
        ensure!(v.get("version").and_then(|x|x.as_u64())==Some(1)&&v.get("repository").and_then(|x|x.as_str())==Some(repo_id),"invalid repository reference manifest");
        let ids=v.get("snapshots").and_then(|x|x.as_array()).context("missing protected snapshots")?;
        for id in ids{
            let id=id.as_str().context("invalid protected snapshot ID")?;
            ensure!(model::valid_hash(id),"invalid protected snapshot ID");
            protected.insert(id.to_owned());
        }
    }
    Ok(protected)
}
/// Destructive maintenance requires exclusive repository use. Local CloudSync
/// readers hold shared locks; official Restic users must also be stopped.
pub fn maintain(config:&Config,password:&str,policy:Retention,apply:bool,exclusive:bool)->Result<MaintenanceReport>{
    require_restic_password(config,password)?;
    use std::collections::{BTreeMap,BTreeSet};
    ensure!([policy.hourly,policy.daily,policy.weekly,policy.monthly].into_iter().all(|n|n>=0)&&policy.last>=1,"invalid retention policy");
    restic_lock::check_context()?;
    let store=config.open()?;
    ensure!(!apply||exclusive,"stop all repository clients before applying retention");
    let mut be=backend(config,store.clone())?;
    be.remove_allowed=apply;
    let health=be.health.clone();
    let repo=repository(be,None)?.open(&credentials(password)?)?;
    let _lock=operation_lock(&store,apply)?;
    repo.verify_current_config()?;
    let native=restic_lock::Lock::acquire_with(store.clone(),repo.key(),repo.repository_hash_algorithm(),apply,health,_lock,None)?;
    let repository=repo.config().id.to_hex().as_str().to_owned();
    let protected=protected_snapshots(&store,&repository)?;
    let snapshots=repo.get_all_snapshots()?;
    let all:BTreeSet<String>=snapshots.iter().map(|s|s.id.to_hex().as_str().to_owned()).collect();
    ensure!(protected.is_subset(&all),"a referenced snapshot is missing; retention refused");
    let mut groups=BTreeMap::<(String,String,Vec<String>),Vec<SnapshotFile>>::new();
    for s in snapshots{groups.entry((s.hostname.clone(),s.label.clone(),s.paths.iter().cloned().collect())).or_default().push(s);}
    let mut opts=rc::KeepOptions::default();
    opts.keep_last=Some(policy.last);opts.keep_hourly=Some(policy.hourly);opts.keep_daily=Some(policy.daily);
    opts.keep_weekly=Some(policy.weekly);opts.keep_monthly=Some(policy.monthly);
    opts.keep_ids=protected.iter().cloned().collect();
    let now=rc::jiff::Zoned::now();
    let mut decisions=Vec::new();let mut remove=Vec::new();
    for (_,snaps) in groups{
        for decision in opts.apply(snaps,&now)?{
            let s=decision.snapshot;let id=s.id.to_hex().as_str().to_owned();
            let pinned=protected.contains(&id)||s.must_keep(&now)||s.tags.contains("cloudsync-keep");
            let keep=decision.keep||pinned;let mut reasons=decision.reasons;
            if pinned{reasons.push("protected reference or keep tag".into());}
            if !keep{remove.push(s.id);}
            decisions.push(RetentionDecision{id,time:s.time.to_string(),label:s.label,keep,reasons});
        }
    }
    decisions.sort_by(|a,b|b.time.cmp(&a.time).then_with(||a.id.cmp(&b.id)));
    if apply{
        ensure!(protected_snapshots(&store,&repository)?==protected&&native.verify().is_ok(),"repository references changed during maintenance");
        repo.delete_snapshots(&remove)?;
    }
    let prune=rc::PruneOptions::default();
    let plan=repo.prune_plan(&prune)?;
    let stats=plan.stats.size_sum();
    let repository_bytes=stats.total().saturating_add(plan.stats.size_unref).saturating_add(plan.stats.size_to_delete.total());
    let unused_pack_bytes=stats.unused.saturating_add(plan.stats.size_unref).saturating_add(plan.stats.size_to_delete.remove);
    if apply{
        ensure!(protected_snapshots(&store,&repository)?==protected&&native.verify().is_ok(),"repository references changed during maintenance");
        repo.prune(&prune,plan)?;
        check_results(repo.check(CheckOptions::default())?)?;
    }
    Ok(MaintenanceReport{snapshots:decisions,protected_snapshots:protected.len(),repository_bytes,unused_pack_bytes,applied:apply})
}
fn check_results(results:rc::CheckResults)->Result<()>{
    for (level,finding) in &results.0{eprintln!("Repository check {level:?}: {finding}");}
    results.is_ok()?;
    Ok(())
}
pub fn check(config:&Config,password:&str,read_data:bool)->Result<()>{
    let (repo,_lock)=open(config,password,None)?;
    let mut opts=CheckOptions::default();opts.read_data=read_data;
    check_results(repo.check(opts)?)
}

// The upstream archiver can continue past an unreadable source entry. Record
// every source failure and delay snapshot publication until the pass completes.
type SourceIter=<LocalSource as ReadSource>::Iter;
type SourceReader=std::io::BufReader<cloudsync_transfer_io::file::Reader>;
#[derive(Default)]
struct Verification{
    failed:AtomicBool,deferred:AtomicBool,hard:AtomicBool,files:AtomicU64,
    local_sources:AtomicU64,local_proofs:Mutex<Vec<LocalContentProof>>,
}
// A receipt is only compact per-file metadata; no open source handles or
// payload copies survive the archiver's bounded reader lifetime.
struct LocalContentProof{
    path:PathBuf,root:PathBuf,token:cloudsync_base::upload_source::SourceGenerationToken,
    consumed:cloudsync_base::upload_source::ActualConsumedContent,
}
fn open_local_backup_source(path:&Path,root:&Path)->Result<cloudsync_base::upload_source::StableUploadSource>{
    Ok(cloudsync_base::upload_source::StableUploadSource::open_workspace(path,root,
        cloudsync_base::upload_source::WorkspaceSourcePolicy{resident_cloud:true,approved_hardlinks:true})?)
}
impl Verification{
    fn record(&self,error:&(dyn std::error::Error+'static)){
        self.failed.store(true,Ordering::Relaxed);
        if cloudsync_base::upload_source::is_deferred(error){self.deferred.store(true,Ordering::Relaxed);}
        else{self.hard.store(true,Ordering::Relaxed);}
    }
    fn hard(&self){self.failed.store(true,Ordering::Relaxed);self.hard.store(true,Ordering::Relaxed);}
    fn verify_local_content(&self,require_all:bool)->Result<()>{
        let proofs=std::mem::take(&mut *self.local_proofs.lock().map_err(|_|anyhow::anyhow!("source proof queue unavailable"))?);
        if require_all{
            ensure!(proofs.len() as u64==self.local_sources.load(Ordering::Relaxed),
                "incremental local source was not consumed; snapshot publication refused");
        }
        // The independent second read is necessary when Rustic has no
        // trusted logical source digest. Native stamps alone miss repeated
        // writes through shared mmap handles. Never replay this unverified
        // logical body from an intermediary file.
        for proof in proofs{
            let renewed=open_local_backup_source(&proof.path,&proof.root)?;
            renewed.verify_generation_content(&proof.token,proof.consumed.digest())?;
            cloudsync_base::upload_source::scan_resolved(&proof.path,renewed.legacy_file_key(),renewed.len());
        }
        Ok(())
    }
}
/// Files with a hard link CloudSync did not create. The snapshot keeps the
/// version of the one before it, or goes without the file, and says so.
struct HeldFiles{
    base:Option<(String,String)>,previous:Mutex<Option<SharedSession>>,
    open:Box<dyn Fn()->Result<Session>+Send+Sync>,label:String,
    /// Path, and whether the version before is in the snapshot.
    files:Mutex<std::collections::BTreeMap<String,bool>>,
}
impl HeldFiles{
    fn new(session:Option<SharedSession>,base:Option<(&str,&str)>,label:&str,open:impl Fn()->Result<Session>+Send+Sync+'static)->Arc<Self>{
        Arc::new(Self{base:base.map(|(id,root)|(id.into(),root.into())),previous:Mutex::new(session),open:Box::new(open),label:label.into(),files:Default::default()})
    }
    fn hold(&self,path:&str)->Result<Option<(Node,SharedSession,Reference)>>{
        let shared={
            let mut previous=self.previous.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
            match previous.as_ref(){Some(session)=>session.clone(),None=>previous.insert(Arc::new(Mutex::new((self.open)()?))).clone()}
        };
        let found={
            let session=shared.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
            let base=match &self.base{Some(base)=>Some(base.clone()),None=>session.latest(&self.label)?.map(|id|(id,"workspace".into()))};
            match base{
                Some((id,root))=>{
                    let full=if root.is_empty(){path.to_owned()}else{format!("{root}/{path}")};
                    let s=session.repo.get_snapshot_from_str(&id,|_|true)?;
                    match session.node(&s,&full)?{
                        Some(n) if n.is_file()=>Some((Reference::from_version(&session.repository_id(),&version(&s,&full,&n)?)?,n)),
                        _=>None,
                    }
                }
                None=>None,
            }
        };
        if self.files.lock().map_err(|_|anyhow::anyhow!("held files unavailable"))?.insert(path.into(),found.is_some()).is_none(){
            eprintln!("FILE ON HOLD {path}: {}; snapshot incomplete: {}",cloudsync_base::upload_source::UploadSourceError::Linked,
                if found.is_some(){"it keeps the previous version"}else{"the file is not in it"});
        }
        Ok(found.map(|(reference,node)|(node,shared,reference)))
    }
    fn description(&self)->Result<Option<String>>{
        const NAMED:usize=20;
        let files=self.files.lock().map_err(|_|anyhow::anyhow!("held files unavailable"))?;
        if files.is_empty(){return Ok(None)}
        let mut out=format!("Incomplete: {} file(s) on hold because of a hard link that CloudSync did not create.",files.len());
        for (kept,title) in [(true,"Previous version kept"),(false,"Not in this snapshot")]{
            let names:Vec<_>=files.iter().filter(|(_,v)|**v==kept).map(|(p,_)|p.as_str()).collect();
            if names.is_empty(){continue}
            out+=&format!(" {title}: {}",names[..names.len().min(NAMED)].join(", "));
            if names.len()>NAMED{out+=&format!(" and {} more",names.len()-NAMED);}
            out.push('.');
        }
        Ok(Some(out))
    }
}
/// One open tells the identity and whether the file has another link.
fn key_and_links(path:&Path,m:&fs::Metadata)->(String,u64){
    File::open(path).ok().and_then(|f|model::history_handle_key(&f).ok()).unwrap_or_else(||(model::file_key(path,m),1))
}
struct CheckedSource{inner:LocalSource,root:PathBuf,rules:Rules,verify:Arc<Verification>,session:Option<SharedSession>,preserved:Option<Arc<tempfile::TempPath>>,held:Arc<HeldFiles>}
struct CheckedIter{inner:SourceIter,root:PathBuf,rules:Rules,verify:Arc<Verification>,session:Option<SharedSession>,held:Arc<HeldFiles>}
enum OpenKind{Local,Reference(SharedSession,Reference)}
enum ReaderKind{Local(SourceReader),Reference(SharedSession,Reference)}
struct CheckedOpen{inner:OpenKind,path:PathBuf,root:PathBuf,size:u64,stamp:Option<std::time::SystemTime>,key:String,verify:Arc<Verification>}
struct CheckedReader{inner:ReaderKind,held:Option<cloudsync_base::upload_source::StableUploadSource>,
    path:PathBuf,root:PathBuf,size:u64,stamp:Option<std::time::SystemTime>,key:String,read:u64,
    consumed:Option<cloudsync_base::upload_source::ContentProofObserver>,verify:Arc<Verification>}
impl Read for CheckedReader{
    fn read(&mut self,buf:&mut [u8])->std::io::Result<usize>{
        let result=match &mut self.inner{
            ReaderKind::Local(r)=>{
                if buf.is_empty(){return Ok(0)}
                if self.read==self.size{
                    let mut extra=[0u8;1];
                    match r.read(&mut extra){
                        Ok(0)=>Ok(0),
                        Ok(_)=>Err(cloudsync_base::upload_source::UploadSourceError::Changed.into()),
                        Err(e)=>Err(e)
                    }
                }else{
                    let want=(self.size-self.read).min(buf.len() as u64) as usize;
                    match r.read(&mut buf[..want]){
                        Ok(0)=>Err(cloudsync_base::upload_source::UploadSourceError::Changed.into()),
                        result=>result
                    }
                }
            },
            ReaderKind::Reference(session,r)=>{
                let len=(r.size.saturating_sub(self.read)).min(buf.len() as u64).min(4*1024*1024) as usize;
                if len==0{return Ok(0)}
                (||->Result<usize>{
                    let session=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
                    let b=session.read_reference(r,self.read,len)?;
                    buf[..len].copy_from_slice(&b);Ok(len)
                })().map_err(std::io::Error::other)
            }
        };
        match result{
            Ok(n)=>{
                if let Some(proof)=self.consumed.as_mut(){
                    if let Err(e)=proof.observe(&buf[..n]){
                        self.verify.record(&e);return Err(e.into())
                    }
                }
                self.read+=n as u64;Ok(n)
            }
            Err(e)=>{
                let e=if self.held.is_some(){
                    cloudsync_base::upload_source::scan_deferred(&self.path,&e).map(std::io::Error::from).unwrap_or(e)
                }else{e};
                self.verify.record(&e);Err(e)
            }
        }
    }
}
impl Drop for CheckedReader{
    fn drop(&mut self){
        let good=self.stamp.is_none_or(|stamp|fs::symlink_metadata(&self.path).ok().is_some_and(|m|
            m.is_file()&&m.len()==self.size&&m.modified().ok()==Some(stamp)&&model::file_key(&self.path,&m)==self.key));
        if let Some(held)=self.held.as_ref(){
            if !good{self.verify.record(&cloudsync_base::upload_source::UploadSourceError::Changed);}
            match held.verify_unchanged(){
                Ok(()) if good&&self.read==self.size=>{
                    let result=(||->Result<()>{
                        let token=held.generation_token()?;
                        let consumed=self.consumed.take().context("missing actual local reader proof")?.finish()?;
                        self.verify.local_proofs.lock().map_err(|_|anyhow::anyhow!("source proof queue unavailable"))?
                            .push(LocalContentProof{path:self.path.clone(),root:self.root.clone(),token,consumed});
                        Ok(())
                    })();
                    if let Err(e)=result{self.verify.record(e.as_ref());}
                },
                Ok(())=>{},
                Err(error)=>self.verify.record(&error),
            }
        }else if !good{self.verify.hard();}
        if self.read!=self.size{
            // An early drop may result from an unrelated write/network error,
            // not proof of a source change. Preserve an already observed
            // typed source error without inventing one from abandonment.
            if !self.verify.deferred.load(Ordering::Relaxed){self.verify.hard();}
        }
    }
}
impl ReadSourceOpen for CheckedOpen{
    type Reader=CheckedReader;
    fn open(self)->rc::RusticResult<Self::Reader>{
        let (inner,held)=match self.inner{
            OpenKind::Local=>{
                let result=(||->Result<_>{
                    let held=open_local_backup_source(&self.path,&self.root)?;
                    if held.len()!=self.size{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    let file=held.open_reader()?;
                    let meta=file.metadata()?;
                    if !self.stamp.is_none_or(|stamp|meta.modified().ok()==Some(stamp))
                        ||model::file_key(&self.path,&meta)!=self.key{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    let input=cloudsync_transfer_io::file::input(&file)?;
                    Ok((ReaderKind::Local(input),Some(held)))
                })();
                result.map_err(|e|{self.verify.record(e.as_ref());err(e)})?
            }
            OpenKind::Reference(session,r)=>(ReaderKind::Reference(session,r),None),
        };
        let consumed=held.as_ref().map(|_|cloudsync_base::upload_source::ContentProofObserver::new(self.size));
        Ok(CheckedReader{inner,held,path:self.path,root:self.root,size:self.size,stamp:self.stamp,key:self.key,read:0,consumed,verify:self.verify})
    }
}
impl Iterator for CheckedIter{
    type Item=rc::RusticResult<ReadSourceEntry<CheckedOpen>>;
    fn next(&mut self)->Option<Self::Item>{
        loop{
            let mut item=match self.inner.next()?{
                Ok(v)=>v,Err(e)=>{self.verify.record(e.as_ref());return Some(Err(e));}
            };
            let result=(||->Result<Option<ReadSourceEntry<CheckedOpen>>>{
                let rel=item.path.strip_prefix(&self.root)?.to_str().context("invalid source path")?.replace('\\',"/");
                if rel.is_empty()||rel.split('/').any(|p|p.eq_ignore_ascii_case(model::WORK))||self.rules.excludes(&rel){return Ok(None)}
                ensure!(model::valid_path(&rel),"unsupported source path");
                let mut remote=None;
                let placeholder=cloudsync_engine::cloud::is_placeholder(&item.path);
                if placeholder{
                    let session=self.session.as_ref().context("cloud workspace requires a connected repository")?;
                    if let Some(info)=cloudsync_engine::cloud::restic_placeholder(&item.path)?{
                        ensure!(info.reference.repository==session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.repository_id(),"foreign repository placeholder");
                        if info.clean{
                            let mut n=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.reference_node(&info.reference)?;
                            n.name=item.node.name.clone();item.node=n;
                            remote=Some(OpenKind::Reference(session.clone(),info.reference));
                        }else{
                            // Dirty placeholders are read through Cloud Filter; missing
                            // ranges are fetched while modified local ranges are preserved.
                            ensure!(item.node.is_file(),"unsupported modified placeholder");
                        }
                    }else{ensure!(item.node.is_dir()||cloudsync_engine::cloud::excluded_placeholder(&item.path)?,"foreign placeholder");}
                }
                let open=if item.node.is_file(){
                    let m=fs::symlink_metadata(&item.path)?;
                    if !m.is_file()||m.len()!=item.node.meta.size{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                    let (key,links)=if placeholder{(model::file_key(&item.path,&m),1)}else{key_and_links(&item.path,&m)};
                    if links>1&&!cloudsync_base::links::is_approved_hardlink(&item.path,&self.root){
                        let Some((mut node,session,reference))=self.held.hold(&rel)? else{return Ok(None)};
                        node.name=item.node.name.clone();
                        let open=CheckedOpen{inner:OpenKind::Reference(session,reference),path:item.path.clone(),root:self.root.clone(),
                            size:node.meta.size,stamp:None,key:String::new(),verify:self.verify.clone()};
                        return Ok(Some(ReadSourceEntry{path:item.path,node,open:Some(open)}))
                    }
                    let inner=match remote{Some(r)=>r,None=>{item.open.context("missing source reader")?;OpenKind::Local}};
                    Some(CheckedOpen{inner,path:item.path.clone(),root:self.root.clone(),size:m.len(),stamp:Some(m.modified()?),key,verify:self.verify.clone()})
                }else{None};
                Ok(Some(ReadSourceEntry{path:item.path,node:item.node,open}))
            })();
            match result{
                Ok(Some(item))=>return Some(Ok(item)),
                Ok(None)=>continue,
                Err(e)=>{self.verify.record(e.as_ref());return Some(Err(err(e)));}
            }
        }
    }
}
// Preserve excluded repository entries in the new snapshot. The temporary
// SQLite table permits a bounded-memory merge with the sorted local walk.
fn preserve_entries(w:&Workspace,rules:&Rules,session:&SharedSession,base:(&str,&str))->Result<Option<Arc<tempfile::TempPath>>>{
    if rules.is_empty(){return Ok(None)}
    let temp=tempfile::NamedTempFile::new_in(&w.work)?.into_temp_path();
    let mut db=rusqlite::Connection::open(&temp)?;
    db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA cache_size=-8192;
        CREATE TABLE preserved(sort_key TEXT PRIMARY KEY,path TEXT NOT NULL,node TEXT NOT NULL,reference TEXT,required INTEGER NOT NULL) WITHOUT ROWID;")?;
    let t=db.transaction()?;
    let session=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
    // An empty workspace is saved without its root directory.
    if session.is_empty(base.0)?{return Ok(None)}
    let repository=session.repository_id();
    let prefix=if base.1.is_empty(){String::new()}else{format!("{}/",base.1)};
    {
        let mut insert=t.prepare_cached("INSERT INTO preserved VALUES(?1,?2,?3,?4,?5)")?;
        let mut require=t.prepare_cached("UPDATE preserved SET required=1 WHERE sort_key=?1")?;
        session.walk_nodes(base.0,base.1,|v,n|{
            let p=v.path.strip_prefix(&prefix).context("repository path outside selected root")?;
            ensure!(model::valid_path(p),"invalid preserved path");
            let excluded=rules.excludes(p);
            if !excluded&&!n.is_dir(){return Ok(())}
            let reference=if n.is_file(){Some(serde_json::to_string(&Reference::from_version(&repository,&v)?)?)}else{None};
            ensure!(n.is_dir()||n.is_file(),"unsupported excluded repository entry");
            insert.execute(rusqlite::params![p.replace('/',"\u{1}"),p,serde_json::to_string(&n)?,reference,excluded])?;
            if excluded{
                // Parents may have been removed locally while an excluded
                // descendant was still present in the repository.
                for(i,_)in p.match_indices('/'){require.execute([p[..i].replace('/',"\u{1}")])?;}
            }
            Ok(())
        })?;
    }
    t.execute("DELETE FROM preserved WHERE required=0",[])?;
    let count:i64=t.query_row("SELECT COUNT(*) FROM preserved",[],|r|r.get(0))?;
    t.commit()?;drop(db);
    Ok(if count==0{None}else{Some(Arc::new(temp))})
}
type SourceItem=rc::RusticResult<ReadSourceEntry<CheckedOpen>>;
struct PreservedIter{
    db:rusqlite::Connection,_file:Arc<tempfile::TempPath>,after:String,root:PathBuf,session:SharedSession,verify:Arc<Verification>,finished:bool,
}
impl PreservedIter{
    fn open(file:Arc<tempfile::TempPath>,root:PathBuf,session:SharedSession,verify:Arc<Verification>)->Result<Self>{
        let db=rusqlite::Connection::open_with_flags(file.as_ref(),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Self{db,_file:file,after:String::new(),root,session,verify,finished:false})
    }
}
impl Iterator for PreservedIter{
    type Item=SourceItem;
    fn next(&mut self)->Option<Self::Item>{
        use rusqlite::OptionalExtension;
        if self.finished{return None}
        let result=(||->Result<Option<ReadSourceEntry<CheckedOpen>>>{
            let row=self.db.prepare_cached("SELECT sort_key,path,node,reference FROM preserved WHERE sort_key>?1 ORDER BY sort_key LIMIT 1")?
                .query_row([&self.after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?))).optional()?;
            let Some((key,path,node,reference))=row else{return Ok(None)};
            self.after=key;
            let node:Node=serde_json::from_str(&node)?;
            let path=self.root.join(path);
            let open=if let Some(raw)=reference{
                let r:Reference=serde_json::from_str(&raw)?;
                let size=r.size;
                Some(CheckedOpen{inner:OpenKind::Reference(self.session.clone(),r),path:path.clone(),root:self.root.clone(),size,stamp:None,key:String::new(),verify:self.verify.clone()})
            }else{None};
            Ok(Some(ReadSourceEntry{path,node,open}))
        })();
        match result{
            Ok(Some(v))=>Some(Ok(v)),
            Ok(None)=>{self.finished=true;None},
            Err(e)=>{self.finished=true;self.verify.record(e.as_ref());Some(Err(err(e)))}
        }
    }
}
struct MergedIter{
    local:std::iter::Peekable<CheckedIter>,
    preserved:Option<std::iter::Peekable<PreservedIter>>,
    initial_error:Option<Box<rc::RusticError>>,
    verify:Arc<Verification>,
}
impl Iterator for MergedIter{
    type Item=SourceItem;
    fn next(&mut self)->Option<Self::Item>{
        if let Some(e)=self.initial_error.take(){self.verify.record(e.as_ref());return Some(Err(e))}
        let result=if let Some(remote)=&mut self.preserved{
            match(self.local.peek(),remote.peek()){
                (Some(Err(_)),_)=>self.local.next(),
                (_,Some(Err(_)))=>remote.next(),
                (Some(Ok(l)),Some(Ok(r)))=>match l.path.cmp(&r.path){
                    std::cmp::Ordering::Less=>self.local.next(),
                    std::cmp::Ordering::Greater=>remote.next(),
                    std::cmp::Ordering::Equal=>{
                        let l=self.local.next().unwrap().unwrap();
                        let r=remote.next().unwrap().unwrap();
                        if l.node.is_dir()&&r.node.is_dir(){Some(Ok(l))}
                        else{self.verify.hard();Some(Err(err(anyhow::anyhow!("local path conflicts with a preserved excluded entry: {}",l.path.display()))))}
                    }
                },
                (None,_)=>remote.next(),
                (_,None)=>self.local.next(),
            }
        }else{self.local.next()};
        if let Some(Ok(v))=&result{
            if !v.node.is_dir(){self.verify.files.fetch_add(1,Ordering::Relaxed);}
            if v.open.as_ref().is_some_and(|open|matches!(open.inner,OpenKind::Local)){
                self.verify.local_sources.fetch_add(1,Ordering::Relaxed);
            }
        }
        result
    }
}
impl ReadSource for CheckedSource{
    type Open=CheckedOpen;
    type Iter=MergedIter;
    fn size(&self)->rc::RusticResult<Option<u64>>{Ok(None)}
    fn entries(&self)->Self::Iter{
        let local=CheckedIter{inner:self.inner.entries(),root:self.root.clone(),rules:self.rules.clone(),verify:self.verify.clone(),session:self.session.clone(),held:self.held.clone()}.peekable();
        let (preserved,initial_error)=match (&self.preserved,&self.session){
            (Some(file),Some(session))=>match PreservedIter::open(file.clone(),self.root.clone(),session.clone(),self.verify.clone()){
                Ok(iter)=>(Some(iter.peekable()),None),Err(e)=>(None,Some(err(e))),
            },
            (Some(_),None)=>(None,Some(err(anyhow::anyhow!("missing repository session")))),
            _=>(None,None),
        };
        MergedIter{local,preserved,initial_error,verify:self.verify.clone()}
    }
}
fn escape_glob(p:&str)->String{
    let mut out=String::new();
    for c in p.chars(){if matches!(c,'*'|'?'|'['|']'|'{'|'}'|'\\'){out.push('\\');}out.push(c);}
    out
}
#[path="restic_backup_binding.rs"]
mod backup_binding;
#[path="restic_backup_profile.rs"]
mod backup_profile;
use backup_profile::{ready_backup_store,backup_identity_read,checked_session_store};
pub use backup_profile::{backup_profile_inspect,bind_backup_profile,bind_registered_backup_profile,BackupProfileIdentity};
pub fn backup_workspace(w:&Workspace,config:&Config,password:&str,label:&str)->Result<Option<Snapshot>>{
    backup_with_session(w,config,password,label,None,None)
}
pub fn backup_with_session(w:&Workspace,config:&Config,password:&str,label:&str,session:Option<SharedSession>,base:Option<(&str,&str)>)->Result<Option<Snapshot>>{
    require_restic_family(config)?;if session.is_none(){require_restic_password(config,password)?;}
    restic_lock::check_context()?;
    w.verify()?;
    ensure!(!label.is_empty()&&label.len()<=256,"invalid snapshot workspace label");
    let (scoped,store,binding)=if let Some(previous)=session.as_ref(){
        (config.clone(),checked_session_store(config,previous)?,None)
    }else{ready_backup_store(w,config)?};
    let config=&scoped;
    store.check_disjoint(&w.root,&w.state)?;
    if let Some(bound)=binding.as_ref(){bound.verify_repository(&backup_identity_read(config,&store,password)?)?;}
    let mounted=session.is_some();
    let expected=base.map(|(snapshot,_)|snapshot);
    let rules=Rules::read(&w.state)?;
    let pending=Arc::new(Mutex::new(None));
    let mut be=backend(config,store.clone())?;be.pending=Some(pending.clone());
    let health=be.health.clone();
    let cached=session.as_ref().map(|session|->Result<_>{
        Ok(CachedCredentials::new(session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.repo.key()))
    }).transpose()?;
    let password_credentials=if cached.is_none(){Some(credentials(password)?)}else{None};
    let authentication=cached.as_ref().map(|value|&value.0).or(password_credentials.as_ref()).context("missing repository credentials")?;
    let repo=repository(be,Some(&w.state.join("restic-cache")))?.open(authentication)?;
    if let Some(bound)=binding.as_ref(){bound.verify_repository(repo.config().id.to_hex().as_str())?;}
    let _lock=operation_lock(&store,false)?;
    repo.verify_current_config()?;
    let _writer=store.lock("cloudsync/writer.lock")?;
    let native=restic_lock::Lock::acquire_with(store.clone(),repo.key(),repo.repository_hash_algorithm(),false,health,_lock,Some(_writer))?;
    let recovered=publication::resume_locked(w,&store,repo.repository_hash_algorithm(),repo.config().id.to_hex().as_str(),label,||Ok(repo.get_matching_snapshots(|s|s.label==label)?.into_iter().max_by(|a,b|a.time.cmp(&b.time).then_with(||a.id.cmp(&b.id))).map(|s|s.id.to_hex().as_str().to_owned())))?;
    if let Some(snapshot)=&recovered{
        if mounted{return Ok(recovered)}
        publication::acknowledge(w,&snapshot.id)?;
    }
    let repo=repo.to_indexed_ids()?;
    let verify_head=||->Result<()>{
        if mounted{
            let current=repo.get_matching_snapshots(|s|s.label==label)?.into_iter().max_by(|a,b|a.time.cmp(&b.time).then_with(||a.id.cmp(&b.id))).map(|s|s.id.to_hex().as_str().to_owned());
            ensure!(current.as_deref()==expected,"repository head changed; refresh workspace before publishing");
        }
        Ok(())
    };
    verify_head()?;
    let mut opts=BackupOptions::default();
    opts.no_scan=true;
    opts.as_path=Some(PathBuf::from("workspace"));
    // Rustic metadata reuse can miss long-lived mmap writes with unchanged
    // native stamps/USN. Full ordinary leaves need real consumed B3 proof.
    // Clean mounted remote references stay repository references.
    opts.parent_opts.force=true;
    opts.parent_opts.skip_if_unchanged=false;
    opts.excludes.iglobs.push(format!("!{}",model::WORK));
    for p in rules.literals(){opts.excludes.iglobs.push(format!("!/{}",escape_glob(p)));}
    for p in rules.globs(){opts.excludes.iglobs.push(if p.contains('/'){format!("!/{p}")}else{format!("!{p}")});}
    let source=LocalSource::new(LocalSourceSaveOptions::default(),&opts.excludes,&LocalSourceFilterOptions::default(),std::slice::from_ref(&w.root))?;
    let verify=Arc::new(Verification::default());
    let preserved=match (&session,base){
        (Some(session),Some(base))=>preserve_entries(w,&rules,session,base)?,
        _=>None,
    };
    let held={
        let (config,store,password,cache)=(config.clone(),store.clone(),password.to_owned(),w.state.join("restic-cache"));
        HeldFiles::new(session.clone(),base,label,move||Session::open_on_store(&config,store.clone(),&password,Some(&cache)))
    };
    let source=CheckedSource{inner:source,root:w.root.clone(),rules,verify:verify.clone(),session,preserved,held:held.clone()};
    let mut sn=SnapshotOptions::default();sn.label=Some(label.into());sn.host=Some(label.into());sn.command=Some("CloudSync workspace backup".into());
    let mut snap=repo.archive(&opts,&source,sn.to_snapshot()?,std::slice::from_ref(&w.root))?;
    w.verify()?;
    if verify.deferred.load(Ordering::Relaxed)&&!verify.hard.load(Ordering::Relaxed){
        return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())
    }
    ensure!(!verify.failed.load(Ordering::Relaxed),"source changed or could not be read; snapshot was not published");
    if let Some(summary)=&snap.summary{
        ensure!(summary.total_files_processed==verify.files.load(Ordering::Relaxed),"incomplete snapshot; publication refused");
    }
    verify.verify_local_content(true)?;
    // Default Rustic grouping is hostname+label+paths. Reuse only the exact
    // prior group, or the explicitly named whole-workspace base. The initial
    // archive snapshot is private in the intercepted pending backend.
    snap.description=held.description()?;
    let parent=if let Some((parent,"workspace"))=base{
        Some(repo.get_snapshot_from_str(parent,|_|true)?)
    }else{
        repo.get_matching_snapshots(|s|s.label==snap.label&&s.hostname==snap.hostname&&s.paths==snap.paths)?
            .into_iter().max_by(|a,b|a.time.cmp(&b.time).then_with(||a.id.cmp(&b.id)))
    };
    if let Some(previous)=&parent{
        if previous.tree==snap.tree{
            pending.lock().map_err(|_|anyhow::anyhow!("snapshot publication unavailable"))?.take();
            verify_head()?;native.verify()?;
            return Ok(recovered)
        }
        snap.parent=Some(previous.id);snap.parents=vec![previous.id];
    }
    // The archiver has saved it without these.
    if snap.parent.is_some()||snap.description.is_some(){
        pending.lock().map_err(|_|anyhow::anyhow!("snapshot publication unavailable"))?.take();
        repo.save_snapshots(vec![snap.clone()])?;
    }
    let publication=pending.lock().map_err(|_|anyhow::anyhow!("snapshot publication unavailable"))?.take();
    if let Some((p,b))=publication{
        snap.id=p.strip_prefix("snapshots/").context("invalid snapshot object path")?.parse()?;
        verify_head()?;native.verify()?;
        let snapshot=snapshot(&snap);
        publication::publish(w,&store,repo.repository_hash_algorithm(),repo.config().id.to_hex().as_str(),label,&p,&b,&snapshot,mounted.then_some(expected))?;
        if !mounted{publication::acknowledge(w,&snapshot.id)?;}
        Ok(Some(snapshot))
    }else{Ok(recovered)}
}
pub fn backup_registered(route:RegisteredWorkspaceRoute,config:&Config,password:&str,label:&str)->Result<Option<Snapshot>>{
    let w=route.open(config,password)?;
    backup_workspace(&w,config,password,label)
}
pub fn backup(root:&Path,state:&Path,config:&Config,password:&str,label:&str)->Result<Option<Snapshot>>{
    require_restic_password(config,password)?;
    let w=Workspace::open(root,state)?;
    backup_workspace(&w,config,password,label)
}
// Pause is acknowledged only when the persisted request has actually been
// read. Both watch and mounted workspace call this again before remote work,
// keeping their previous late guard while leaving local observation intact.
pub(crate) fn observe_pause_state(request:&Path,previous:&mut bool)->Result<bool>{
    let active=cloudsync_engine::pause_hydration::pause_active(request)?;
    if active!=*previous{
        cloudsync_base::sync_protocol::emit_sync_paused(active);
        *previous=active;
    }
    Ok(active)
}
pub fn watch_registered(route:RegisteredWorkspaceRoute,config:&Config,password:&str,label:&str,policy:Policy)->Result<()>{
    watch_workspace(route.open(config,password)?,config,password,label,policy)
}
pub fn watch(root:&Path,state:&Path,config:&Config,password:&str,label:&str,policy:Policy)->Result<()>{
    require_restic_password(config,password)?;
    watch_workspace(Workspace::open(root,state)?,config,password,label,policy)
}
fn watch_workspace(w:Workspace,config:&Config,password:&str,label:&str,policy:Policy)->Result<()>{
    use cloudsync_engine::{backup_changes as changes,index::Index};
    use cloudsync_base::observer::{Observer,Scan};
    use rusqlite::OptionalExtension;
    let (scoped,store,binding)=ready_backup_store(&w,config)?;let config=&scoped;
    store.check_disjoint(&w.root,&w.state)?;
    if let Some(bound)=binding.as_ref(){bound.verify_repository(&backup_identity_read(config,&store,password)?)?;}
    let authenticated=Session::open_on_store(config,store,password,Some(&w.state.join("restic-cache")))?;
    if let Some(bound)=binding.as_ref(){bound.verify_repository(&authenticated.repository_id())?;}
    let session=Arc::new(Mutex::new(authenticated));
    let db=Index::open(&w.state.join("restic-watch.sqlite"),&w.root)?;changes::initialize(&db)?;
    let (tx,mut rx)=cloudsync_base::observer::wake_channel();
    let signal=tx.clone();
    let mut observer=match Observer::start(&w.root,move||{let _=signal.try_send(());}){
        Ok(o)=>Some(o),
        Err(error)=>{eprintln!("Restic local filesystem watcher unavailable ({error:#}); falling back to periodic metadata scans");None}
    };
    if let Some(observer)=&observer{let _=observer.take(false);}
    changes::observe(&w,&db,Scan::Full(true),true)?;
    let fallback_poll=policy.quiet.min(Duration::from_secs(30)).max(Duration::from_secs(5));
    let mut last_observer_retry=Instant::now();
    let mut last_fallback_scan=Instant::now();
    let mut fallback_dirty=false;
    let mut gate=Pending::new(policy)?;gate.changed(Instant::now());
    let mut last_verify=Instant::now();
    let mut rules=serde_json::to_string(&Rules::read(&w.state)?)?;
    let controls=cloudsync_base::sync_runtime::ControlFiles::new(&w.state);
    let mut paused=false;
    loop{
        if controls.take_stop()?{return Ok(())}
        observe_pause_state(controls.pause_path(),&mut paused)?;
        let now=Instant::now();
        if observer.is_none()&&last_observer_retry.elapsed()>=Duration::from_secs(30){
            last_observer_retry=now;
            let signal=tx.clone();
            match Observer::start(&w.root,move||{let _=signal.try_send(());}){
                Ok(o)=>{let _=o.take(false);observer=Some(o);fallback_dirty=false;eprintln!("Restic local filesystem watcher recovered");}
                Err(error)=>{eprintln!("Restic local filesystem watcher retry failed ({error:#}); continuing periodic metadata scans");}
            }
        }
        let new_rules=serde_json::to_string(&Rules::read(&w.state)?)?;
        let manual=controls.take_sync(paused)?;
        let force=manual||new_rules!=rules||last_verify.elapsed()>=Duration::from_secs(900);
        let fallback_due=!force&&observer.is_none()&&last_fallback_scan.elapsed()>=fallback_poll;
        let scan=if force{Scan::Full(true)}
            else if let Some(observer)=&observer{observer.take(false)}
            else if fallback_due{last_fallback_scan=now;Scan::Full(false)}
            else{Scan::Unchanged};
        match changes::observe(&w,&db,scan,!force){
            Ok(Scan::Unchanged)=>{},
            Ok(_)=>{
                if fallback_due{
                    if !fallback_dirty{gate.changed(now);fallback_dirty=true;}
                }else{
                    gate.changed(now);
                }
                if force{last_verify=now;rules=new_rules;}
            },
            Err(error)=>{if let Some(observer)=&observer{observer.invalidate();}cloudsync_base::sync_protocol::emit_sync_error(&format!("{error:#}"));rx.wait(Duration::from_secs(1));continue}
        }
        if !observe_pause_state(controls.pause_path(),&mut paused)?&&gate.due(now){
            gate.attempted(now);cloudsync_base::sync_protocol::emit_sync_start();
            let result=(||->Result<()>{
                if let Some(snapshot)=recover_publication(&w,config,label,&session)?{
                    acknowledge_publication(&w,&snapshot.id)?;
                    db.db.execute("INSERT INTO meta VALUES('backup_head',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[&snapshot.id])?;
                }
                let fresh=Session::reopen(&session,config,Some(&w.state.join("restic-cache")))?;
                let head=fresh.latest(label)?;
                let old={
                    let mut current=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
                    std::mem::replace(&mut *current,fresh)
                };
                drop(old); // Cleanup can wait for the shared I/O executor.
                let previous:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='backup_head'",[],|row|row.get(0)).optional()?;
                let result=if let (Some(paths),Some(head))=(changes::pending(&db)?,head.as_deref().filter(|head|previous.as_deref()==Some(*head))){
                    backup_changed(&w,config,label,session.clone(),head,&paths)?
                }else{backup_with_session(&w,config,password,label,Some(session.clone()),head.as_deref().map(|head|(head,"workspace")))?};
                if let Some(snapshot)=result{
                    db.db.execute("INSERT INTO meta VALUES('backup_head',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[&snapshot.id])?;
                    acknowledge_publication(&w,&snapshot.id)?;
                    println!("SNAPSHOT {}",serde_json::to_string(&snapshot)?);
                }
                changes::complete(&db)?;Ok(())
            })();
            match result{
                Ok(())=>{cloudsync_base::sync_protocol::emit_sync_ok();gate.completed();fallback_dirty=false;},
                Err(error) if cloudsync_base::upload_source::is_deferred(error.as_ref())=>cloudsync_base::upload_source::emit_sync_deferred(),
                Err(error)=>{
                    if cloudsync_base::sync_autorepair::is_offline_sync_error(&error){
                        cloudsync_base::sync_protocol::emit_sync_status_error("offline",None,&format!("{error:#}"));
                    }else{
                        cloudsync_base::sync_protocol::emit_sync_error(&format!("{error:#}"));
                    }
                }
            }
        }
        rx.wait(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests{
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    #[cfg(windows)]
    #[test]
    fn full_backup_same_metadata_mmap_requires_new_snapshot_and_identical_noop()->Result<()>{
        use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
        use windows_sys::Win32::{Foundation::CloseHandle,System::Memory::{
            CreateFileMappingW,MapViewOfFile,FlushViewOfFile,UnmapViewOfFile,PAGE_READWRITE,FILE_MAP_WRITE}};
        const M:usize=1024*1024;const LEN:usize=64*M;
        let t=tempfile::tempdir()?;
        let root=t.path().join("source");let state=t.path().join("state");
        fs::create_dir(&root)?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([
            ("root".into(),t.path().join("repository").to_str().unwrap().into())]),credentials:Default::default()};
        let password="isolated-restic-mmap-repository";
        init_with_cheap_key(&config,password)?;
        let path=root.join("mapped.bin");
        let mut writer=fs::OpenOptions::new().create_new(true).read(true).write(true).share_mode(7).open(&path)?;
        let block=vec![b'A';M];for _ in 0..LEN/M{writer.write_all(&block)?;}writer.sync_all()?;
        let mapping=unsafe{CreateFileMappingW(writer.as_raw_handle() as _,std::ptr::null(),PAGE_READWRITE,0,0,std::ptr::null())};
        ensure!(!mapping.is_null(),"fixture map failed");
        let view=unsafe{MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,LEN)};
        ensure!(!view.Value.is_null(),"fixture view failed");
        struct MapGuard(windows_sys::Win32::Foundation::HANDLE,windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS);
        impl Drop for MapGuard{fn drop(&mut self){unsafe{UnmapViewOfFile(self.1);CloseHandle(self.0);}}}
        let mapped=MapGuard(mapping,view);
        unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'B',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture flush");}
        let old_stamp=path.metadata()?.modified()?;
        let a=backup(&root,&state,&config,password,"mmap-proof")?.context("initial snapshot missing")?;
        unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'C',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture flush changed");}
        ensure!(path.metadata()?.modified()?==old_stamp&&path.metadata()?.len()==LEN as u64,
            "fixture did not reproduce same-length/same-mtime mmap generation");
        let b=backup(&root,&state,&config,password,"mmap-proof")?.context("metadata-only parent reused changed body")?;
        assert_ne!(a.id,b.id);
        assert!(backup(&root,&state,&config,password,"mmap-proof")?.is_none(),
            "actual identical full body must not create duplicate snapshot");
        assert_eq!(snapshots(&config,password)?.len(),2);
        drop(mapped);drop(writer);
        // Actual restored logical B3 using bounded repository range reads.
        // No second complete raw file is constructed by the test.
        let session=Session::open(&config,password,None)?;
        for (id,byte) in [(&a.id,b'B'),(&b.id,b'C')]{
            let mut actual=blake3::Hasher::new();let mut expected=blake3::Hasher::new();let block=vec![byte;M];
            for off in (0..LEN).step_by(M){
                let body=session.read_range(id,"workspace/mapped.bin",off as u64,M)?;
                actual.update(&body);expected.update(&block);
            }
            assert_eq!(actual.finalize(),expected.finalize());
        }
        println!("RESTIC FULL same-metadata 64MiB mmap changed snapshot, exact same-tree no-op, both actual repository bodies verified B3");
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn consumed_local_reader_proof_rejects_same_metadata_mixed_stream()->Result<()>{
        use std::os::windows::{fs::OpenOptionsExt,io::AsRawHandle};
        use windows_sys::Win32::{Foundation::CloseHandle,System::Memory::{
            CreateFileMappingW,MapViewOfFile,FlushViewOfFile,UnmapViewOfFile,PAGE_READWRITE,FILE_MAP_WRITE}};
        // 64MiB production-like read, exactly one synthetic source file.
        const M:usize=1024*1024;const LEN:usize=64*M;
        let dir=tempfile::tempdir()?;let path=dir.path().join("source.bin");
        let mut writer=fs::OpenOptions::new().create_new(true).read(true).write(true).share_mode(7).open(&path)?;
        let block=vec![b'A';M];
        for _ in 0..LEN/M{writer.write_all(&block)?;}writer.sync_all()?;
        let mapping=unsafe{CreateFileMappingW(writer.as_raw_handle() as _,std::ptr::null(),PAGE_READWRITE,0,0,std::ptr::null())};
        ensure!(!mapping.is_null(),"fixture map failed");
        let view=unsafe{MapViewOfFile(mapping,FILE_MAP_WRITE,0,0,LEN)};
        ensure!(!view.Value.is_null(),"fixture view failed");
        struct MapGuard(windows_sys::Win32::Foundation::HANDLE,windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS);
        impl Drop for MapGuard{fn drop(&mut self){unsafe{UnmapViewOfFile(self.1);CloseHandle(self.0);}}}
        let _mapped=MapGuard(mapping,view);
        // Establish active mmap/write generation before opening the reader.
        unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'B',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture flush");}
        let verification=Arc::new(Verification::default());
        verification.local_sources.store(1,Ordering::Relaxed);
        let metadata=fs::symlink_metadata(&path)?;
        let open=CheckedOpen{inner:OpenKind::Local,path:path.clone(),root:dir.path().to_owned(),
            size:LEN as u64,stamp:Some(metadata.modified()?),key:model::file_key(&path,&metadata),verify:verification.clone()};
        let mut reader=open.open()?;
        let mut input=vec![0u8;M];
        for _ in 0..LEN/M/2{reader.read_exact(&mut input)?;}
        unsafe{std::ptr::write_bytes(view.Value.cast::<u8>(),b'C',LEN);ensure!(FlushViewOfFile(view.Value,LEN)!=0,"fixture flush changed");}
        for _ in LEN/M/2..LEN/M{reader.read_exact(&mut input)?;}
        assert_eq!(reader.read(&mut input)?,0);drop(reader);
        // If the OS happens to report changed metadata, the first guard
        // already refused; otherwise the real consumed/reopened B3 must.
        if !verification.failed.load(Ordering::Relaxed){
            assert_eq!(metadata.modified()?,fs::symlink_metadata(&path)?.modified()?);
            let error=verification.verify_local_content(true).unwrap_err();
            assert!(cloudsync_base::upload_source::is_deferred(error.as_ref()));
            println!("RESTIC-MMAP-PROOF exact same metadata, actual independent BLAKE3 rejected mixed body");
        }else{
            assert!(verification.deferred.load(Ordering::Relaxed));
            println!("RESTIC-MMAP-PROOF native metadata/identity guard deferred before final digest");
        }
        assert_eq!(dir.path().read_dir()?.count(),1);
        Ok(())
    }
    #[test]
    fn source_deferral_survives_rustic_error_and_does_not_mask_corruption(){
        let verification=Verification::default();
        let pending=err(cloudsync_base::upload_source::UploadSourceError::Busy.into());
        assert!(cloudsync_base::upload_source::is_deferred(pending.as_ref()));
        verification.record(pending.as_ref());
        assert!(verification.failed.load(Ordering::Relaxed)&&verification.deferred.load(Ordering::Relaxed));
        assert!(!verification.hard.load(Ordering::Relaxed));
        let unrelated=err(anyhow::anyhow!("synthetic repository structure failure"));
        assert!(!cloudsync_base::upload_source::is_deferred(unrelated.as_ref()));
        verification.record(unrelated.as_ref());
        assert!(verification.hard.load(Ordering::Relaxed));
    }
    #[test]
    fn repository_names_are_independent_of_workspace_restrictions(){
        for p in [".cloudsync-work/item","source/CON","source/name:with-colon","source/name\\with-backslash","source/trailing."]{
            assert!(valid_repository_path(p),"{p}");
            assert!(!model::valid_path(p),"{p}");
            assert_eq!(snapshot_path(&format!("/{p}")).unwrap(),p);
        }
        for p in ["","/x","x//y","x/..","x/./y","x/","x\0y"]{assert!(!valid_repository_path(p),"{p:?}");}
    }
    #[test]
    fn mounted_backup_preserves_excluded_repository_entries(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("dir/keep.txt"),b"preserved remote file").unwrap();
        fs::write(root.join("dir/remove.txt"),b"deleted remote file").unwrap();
        fs::write(root.join("edit.txt"),b"old").unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),t.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="preserve-test";
        init_with_cheap_key(&config,password).unwrap();
        let a=backup(&root,&state,&config,password,"preserve").unwrap().unwrap();
        fs::write(state.join("exclusions.txt"),"dir/keep.txt\n").unwrap();
        fs::remove_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("edit.txt"),b"new").unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let session=Arc::new(Mutex::new(Session::open(&config,password,None).unwrap()));
        let b=backup_with_session(&w,&config,password,"preserve",Some(session),Some((&a.id,"workspace"))).unwrap().unwrap();
        let s=Session::open(&config,password,None).unwrap();
        assert_eq!(s.read_range(&b.id,"workspace/dir/keep.txt",0,21).unwrap(),b"preserved remote file");
        assert!(s.read_range(&b.id,"workspace/dir/remove.txt",0,1).is_err());
        assert_eq!(s.read_range(&b.id,"workspace/edit.txt",0,3).unwrap(),b"new");
        assert!(!root.join("dir").exists());
    }
    #[test]
    fn a_foreign_hard_link_holds_only_its_own_file_in_a_snapshot()->Result<()>{
        let t=tempfile::tempdir()?;let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir_all(root.join("dir"))?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),t.path().join("repository").to_str().unwrap().into())]),credentials:Default::default()};
        let password="held-test";init_with_cheap_key(&config,password)?;
        for (p,b) in [("dir/linked","one"),("other","one")]{fs::write(root.join(p),b)?;}
        let read=|id:&str,p:&str,len:usize|Session::open(&config,password,None)?.read_range(id,&format!("workspace/{p}"),0,len);
        let run=||backup(&root,&state,&config,password,"held");
        assert_eq!(run()?.unwrap().description,None);
        // A file that has a version keeps it, a new one is left out. Both are named.
        fs::hard_link(root.join("dir/linked"),t.path().join("outside"))?;fs::write(t.path().join("outside"),"two")?;
        fs::write(root.join("new"),"new")?;fs::hard_link(root.join("new"),t.path().join("outside new"))?;
        fs::write(root.join("other"),"two")?;
        let held=run()?.context("the other file was not saved")?;
        assert_eq!((read(&held.id,"dir/linked",3)?,read(&held.id,"other",3)?),(b"one".to_vec(),b"two".to_vec()));
        assert!(read(&held.id,"new",3).is_err());
        let text="Incomplete: 2 file(s) on hold because of a hard link that CloudSync did not create. Previous version kept: dir/linked. Not in this snapshot: new.";
        assert_eq!(held.description.as_deref(),Some(text));
        assert_eq!(snapshots(&config,password)?[0].description.as_deref(),Some(text),"not recorded in the repository");
        assert!(run()?.is_none(),"nothing changed");
        // The same in a mounted or watched workspace, complete and incremental.
        let w=Workspace::open(&root,&state)?;
        let session=Arc::new(Mutex::new(Session::open(&config,password,None)?));
        fs::write(root.join("other"),"three")?;
        let full=backup_with_session(&w,&config,password,"held",Some(session),Some((&held.id,"workspace")))?.unwrap();
        publication::acknowledge(&w,&full.id)?;
        assert_eq!((read(&full.id,"dir/linked",3)?,full.description.as_deref()),(b"one".to_vec(),Some(text)));
        let session=Arc::new(Mutex::new(Session::open(&config,password,None)?));
        fs::write(root.join("other"),"four")?;
        let paths=["dir/linked","new","other"].map(|p|(p.to_owned(),false)).into();
        let part=backup_changed(&w,&config,"held",session,&full.id,&paths)?.unwrap();
        publication::acknowledge(&w,&part.id)?;
        assert_eq!((read(&part.id,"dir/linked",3)?,part.description.as_deref()),(b"one".to_vec(),Some(text)));
        drop(w);
        // Without the other links everything is saved again.
        for p in ["outside","outside new"]{fs::remove_file(t.path().join(p))?;}
        let whole=run()?.unwrap();
        assert_eq!((read(&whole.id,"dir/linked",3)?,read(&whole.id,"new",3)?,whole.description),(b"two".to_vec(),b"new".to_vec(),None));
        Ok(())
    }
    #[test]
    fn a_workspace_may_be_empty_between_snapshots(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),t.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="empty-test";
        init_with_cheap_key(&config,password).unwrap();
        let mut head=backup(&root,&state,&config,password,"empty").unwrap().unwrap().id;
        fs::write(state.join("exclusions.txt"),"excluded.txt\n").unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        for bytes in [Some(b"one"),None,Some(b"two")]{
            let file=root.join("file.txt");
            match bytes{Some(bytes)=>fs::write(&file,bytes).unwrap(),None=>fs::remove_file(&file).unwrap()}
            let session=Arc::new(Mutex::new(Session::open(&config,password,None).unwrap()));
            head=backup_with_session(&w,&config,password,"empty",Some(session),Some((&head,"workspace"))).unwrap().unwrap().id;
            publication::acknowledge(&w,&head).unwrap();
            let saved=Session::open(&config,password,None).unwrap();
            assert_eq!(saved.entry_version(&head,"workspace/file.txt").unwrap().is_some(),bytes.is_some());
        }
    }
    #[test]
    fn local_repository_versions_ranges_and_identical_snapshot(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("source");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),t.path().join("repository").to_str().unwrap().into())]),credentials:Default::default()};
        let password="native-test-repository-password";
        init_with_cheap_key(&config,password).unwrap();
        fs::write(root.join("file"),b"original-data").unwrap();
        fs::write(root.join("transient.tmp"),b"temporary").unwrap();
        let a=backup(&root,&state,&config,password,"test").unwrap().unwrap();
        assert!(backup(&root,&state,&config,password,"test").unwrap().is_none());
        fs::write(root.join("file"),b"new-file-data").unwrap();
        let b=backup(&root,&state,&config,password,"test").unwrap().unwrap();
        let stale=Arc::new(Mutex::new(Session::open(&config,password,None).unwrap()));
        {
            let w=Workspace::open(&root,&state).unwrap();
            assert!(backup_with_session(&w,&config,password,"test",Some(stale.clone()),Some((&a.id,"workspace"))).unwrap_err().to_string().contains("repository head changed"));
            assert_eq!(snapshots(&config,password).unwrap().len(),2);
            let store=config.open().unwrap();
            let writer=store.lock("cloudsync/writer.lock").unwrap();
            assert!(backup_with_session(&w,&config,password,"test",Some(stale.clone()),Some((&b.id,"workspace"))).is_err());
            drop(writer);
        }
        drop(stale);
        let session=Session::open(&config,password,None).unwrap();
        assert_eq!(session.read_range(&a.id,"workspace/file",1,4).unwrap(),b"rigi");
        assert_eq!(session.read_range(&b.id,"workspace/file",0,3).unwrap(),b"new");
        assert_eq!(session.history("workspace/file",Some("test")).unwrap().len(),2);
        let mut names=Vec::new();
        session.tree(&b.id,"workspace",|v|{names.push(v.path);Ok(())}).unwrap();
        assert_eq!(names,vec!["workspace/file"]);
        let out=t.path().join("export");
        session.export(&a.id,"workspace/file",&out).unwrap();
        assert_eq!(fs::read(&out).unwrap(),b"original-data");
        assert!(session.export(&b.id,"workspace/file",&out).is_err());
        check(&config,password,true).unwrap();
        let repo=session.repository_id();
        let store=config.open().unwrap();
        let manifest="cloudsync/refs/test.json";
        store.put_bytes(manifest,&serde_json::to_vec(&serde_json::json!({"version":1,"repository":repo,"workspace":"test","snapshots":[a.id]})).unwrap()).unwrap();
        let policy=||Retention{hourly:0,daily:0,weekly:0,monthly:0,last:1};
        let preview=maintain(&config,password,policy(),false,false).unwrap();
        assert_eq!(preview.protected_snapshots,1);
        assert!(preview.snapshots.iter().all(|s|s.keep));
        assert!(maintain(&config,password,policy(),true,true).is_err());
        drop(session);
        maintain(&config,password,policy(),true,true).unwrap();
        assert_eq!(Session::open(&config,password,None).unwrap().history("workspace/file",Some("test")).unwrap().len(),2);
        store.delete_file(manifest).unwrap();
        maintain(&config,password,policy(),true,true).unwrap();
        assert_eq!(Session::open(&config,password,None).unwrap().history("workspace/file",Some("test")).unwrap().len(),1);
        check(&config,password,true).unwrap();
    }
}

#[path="repository_lock.rs"]
mod repository_lock;
pub use repository_lock::unlock;

#[path="restic_crypto.rs"]
mod crypto;
#[path="restic_tree.rs"]
mod tree_writer;

#[path="restic_lock.rs"]
mod restic_lock;

#[path="restic_delta.rs"]
mod delta;
pub use delta::backup_changed;

#[path="restic_publication.rs"]
mod publication;
#[doc(hidden)] pub use publication::has_pending as publication_pending;
pub use publication::{recover as recover_publication,acknowledge as acknowledge_publication};

#[path="restic_changes.rs"]
mod repository_changes;


#[cfg(test)]
#[test]
fn native_restic_family_and_password_reject_before_source_state_or_repo_creation()->Result<()>{
    let d=tempfile::tempdir()?;let source=d.path().join("source");let state=d.path().join("state");let repo=d.path().join("repo");
    let config:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
      "options":{"root":repo.to_str().unwrap()}}))?;
    assert!(init(&config,"native-password").is_err());assert!(backup(&source,&state,&config,"native-password","label").is_err());
    let config:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256",
      "options":{"root":repo.to_str().unwrap()}}))?;
    assert!(init(&config,"").is_err());assert!(backup(&source,&state,&config,"","label").is_err());
    assert!(!source.exists()&&!state.exists()&&!repo.exists());
    Ok(())
}


#[cfg(test)]
#[test]
fn native_restic_init_compression_does_not_rewrite_attached_repository()->Result<()>{
    let d=tempfile::tempdir()?;let path=d.path().join("repo");
    let mut config:Config=serde_json::from_value(serde_json::json!({"backend":"local",
        "processor_family":"restic","restic_repository_format":"restic_sha256","restic_native_compression":0,
        "options":{"root":path.to_str().unwrap()}}))?;
    let pw="isolated-native-compression-fixture";
    init(&config,pw)?;
    let info=Session::open(&config,pw,None)?.native_repository_info();
    assert_eq!(info.version,2);assert_eq!(info.compression,Some(0));
    let original=fs::read(path.join("config"))?;
    config.restic_native_compression=Some(7);
    let attached=Session::open(&config,pw,None)?.native_repository_info();
    assert_eq!(attached.repository,info.repository);assert_eq!(attached.compression,Some(0));
    assert!(init(&config,pw).is_err());assert_eq!(fs::read(path.join("config"))?,original);
    Ok(())
}

#[cfg(test)]
mod format_proof_tests{
    use super::*;
    use cloudsync_engine::{processor_family_gate as gate,workspaces::Registry};
    const PASSWORD:&str="isolated-format-proof-fixture";
    fn config(repository:&Path)->Result<Config>{
        Ok(serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"restic",
            "restic_repository_format":"restic_sha256","options":{"root":repository.to_str().context("fixture path")?}}))?)
    }
    fn private_repository(path:&Path)->Result<()>{
        let mut native=config(path)?;native.restic_repository_format=Some(cloudsync_store::remote_store::ResticRepositoryFormat::NativeBlake3);
        init(&native,PASSWORD)
    }
    fn names(path:&Path)->Result<Vec<PathBuf>>{
        let mut out=Vec::new();
        for entry in fs::read_dir(path)?{let p=entry?.path();if p.is_dir(){out.extend(names(&p)?);}out.push(p);}
        out.sort();Ok(out)
    }
    #[test]
    fn only_the_repository_proves_the_standard_format()->Result<()>{
        let d=tempfile::tempdir()?;let repository=d.path().join("standard");let standard=config(&repository)?;
        init(&standard,PASSWORD)?;
        // Hold a real exclusive operation lock. The legacy authentication is
        // not an ordinary snapshot session and must not attempt a shared lock.
        let held=repository_lock(&Store::Local(repository.canonicalize()?),"operation.lock",true)?.context("actual local test lock")?;
        let before=names(&repository)?;
        let locks=repository.join("locks");
        let lock_mtime=fs::metadata(&locks)?.modified()?;
        prove_standard_format(&standard,PASSWORD)?.require(&standard)?;
        assert!(prove_standard_format(&standard,"another password").is_err());
        assert_eq!(names(&repository)?,before);
        assert_eq!(fs::metadata(&locks)?.modified()?,lock_mtime,"format proof must not create/remove a native repository lock");
        drop(held);
        let private=d.path().join("private");private_repository(&private)?;
        let empty=d.path().join("empty");fs::create_dir(&empty)?;
        let missing=d.path().join("absent-parent").join("repository");
        assert!(prove_standard_format(&config(&missing)?,PASSWORD).is_err());
        assert!(!missing.parent().unwrap().exists(),"legacy proof must not create an absent Local storage root");
        for path in [&private,&empty]{
            let before=names(path)?;
            assert!(prove_standard_format(&config(path)?,PASSWORD).is_err());
            assert_eq!(names(path)?,before);
        }
        assert!(prove_standard_format(&standard,PASSWORD)?.require(&config(&private)?).is_err());Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn a_repository_below_a_linked_folder_proves_its_format()->Result<()>{
        let d=tempfile::tempdir()?;let base=d.path().canonicalize()?;
        let disk=base.join("disk");fs::create_dir(&disk)?;std::os::unix::fs::symlink(&disk,base.join("link"))?;
        let linked=config(&base.join("link/repository"))?;
        assert!(prove_standard_format(&linked,PASSWORD).is_err());assert!(names(&disk)?.is_empty(),"a proof creates nothing");
        init(&config(&disk.join("repository"))?,PASSWORD)?;let before=names(&disk.join("repository"))?;
        prove_standard_format(&linked,PASSWORD)?.require(&linked)?;
        assert_eq!(names(&disk.join("repository"))?,before);Ok(())
    }
    #[test]
    fn registration_without_format_continues_only_with_its_proven_repository()->Result<()>{
        let d=tempfile::tempdir()?;let base=d.path().canonicalize()?;
        let (root,state,repository)=(base.join("files"),base.join("index"),base.join("repository"));
        fs::create_dir(&root)?;fs::write(root.join("a.txt"),b"kept")?;
        let storage=config(&repository)?;init_with_cheap_key(&storage,PASSWORD)?;
        let registry=Registry::owned_fixture(&d)?;
        let route=|config:&Config,password:&str,enroll|RegisteredWorkspaceRoute::preflight_in(registry.clone(),"old",&root,&state,config,password,false,enroll);
        let w=route(&storage,PASSWORD,true)?.open(&storage,PASSWORD)?;
        gate::forget_restic_format(&registry,"old",&w,&storage)?;drop(w);
        let lacks=||gate::restic_scope_lacks_format(&registry,"old",&root,&state,&storage);
        assert!(lacks()?);
        // Ordinary old Local backup rows did not persist a repository ID.
        let before=names(&repository)?;
        assert!(route(&storage,PASSWORD,false).is_err());assert!(lacks()?);
        assert_eq!(names(&repository)?,before);
        // A previously mounted workspace uses the actual authenticated A ID
        // and the same root-bound durable Index binding writer as production.
        let original=prove_standard_format(&storage,PASSWORD)?.repository;
        {
            let w=Workspace::open(&root,&state)?;
            let db=cloudsync_engine::index::Index::open(&w.state.join("restic-workspace.db"),&w.root)?;
            persist_mounted_repository_binding(&db,&original,"old",None,None)?;
        }
        // Another password, repository or format leaves the registration as it is.
        assert!(route(&storage,"another password",false).is_err());
        let other=config(&base.join("other"))?;init_with_cheap_key(&other,PASSWORD)?;
        assert!(route(&other,PASSWORD,false).is_err());
        let kept=base.join("kept");fs::rename(&repository,&kept)?;
        // Same address, same password, same standard format: different actual
        // authenticated repository identity. Must not migrate the scope.
        init_with_cheap_key(&storage,PASSWORD)?;
        let foreign=prove_standard_format(&storage,PASSWORD)?.repository;
        assert_ne!(foreign,original);
        let snapshot=|dir:&Path|->Result<Vec<(PathBuf,Option<String>)>>{
            names(dir)?.into_iter().map(|p|Ok((p.clone(),if p.is_file(){Some(model::digest(&fs::read(&p)?))}else{None}))).collect()
        };
        let prior_row=||->Result<(Vec<u8>,String,String)>{
            let conn=rusqlite::Connection::open_with_flags(state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(conn.query_row("SELECT owner,owner_b3,family FROM processor_family_binding WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?)
        };
        let before=snapshot(&repository)?;let original_row=prior_row()?;
        let error=route(&storage,PASSWORD,false).err().context("foreign standard repository accepted")?;
        assert!(format!("{error:#}").contains("legacy mounted repository ID changed"));
        assert!(lacks()?);assert_eq!(snapshot(&repository)?,before);assert_eq!(prior_row()?,original_row);
        fs::rename(&repository,base.join("foreign-standard"))?;
        private_repository(&repository)?;
        assert!(route(&storage,PASSWORD,false).is_err());
        assert!(lacks()?);
        fs::rename(&repository,base.join("private"))?;fs::rename(&kept,&repository)?;
        let w=route(&storage,PASSWORD,false)?.open(&storage,PASSWORD)?;
        backup_workspace(&w,&storage,PASSWORD,"old")?;drop(w);
        assert!(!lacks()?);
        route(&storage,PASSWORD,false)?.open(&storage,PASSWORD)?;
        assert!(route(&other,PASSWORD,false).is_err());Ok(())
    }
    /// Requires an independently verified disposable non-admin Windows principal,
    /// exact developer Desktop with that SID compiled in, paired real cloudsync.exe,
    /// and the already verified official Restic executable. No product-user CF root.
    #[cfg(windows)]
    #[test]
    #[ignore="requires isolated interactive non-admin Windows SID and official Restic oracle"]
    fn actual_gui_registered_legacy_final_callback()->Result<()>{
        use std::{process::{Command,Stdio},time::{Duration,Instant}};
        use protocol_digest::{Digest,Sha256};
        use std::os::windows::fs::OpenOptionsExt;
        let desktop=PathBuf::from(std::env::var_os("CLOUDSYNC_OWNED_RESTIC_GUI_DESKTOP").context("explicit developer Desktop path required")?).canonicalize()?;
        ensure!(desktop.file_name().and_then(|n|n.to_str())==Some("CloudSyncDesktopFirstUseTest.exe")&&desktop.with_file_name("cloudsync.exe").is_file(),"exact paired developer Desktop/CLI required");
        let oracle=PathBuf::from(std::env::var_os("CLOUDSYNC_OWNED_RESTIC_ORACLE").context("explicit official Restic oracle required")?).canonicalize()?;
        let mut oracle_file=fs::OpenOptions::new().read(true).share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ).open(&oracle)?;
        let mut sha=Sha256::new();let mut buffer=vec![0u8;1024*1024];
        loop{let n=oracle_file.read(&mut buffer)?;if n==0{break}sha.update(&buffer[..n]);}
        ensure!(oracle_file.metadata()?.len()==40_002_560&&hex::encode(sha.finalize())=="2683eb2b061f11568b9132ac0242f183ba4b3a0ed7630f1186a57e889c82a0e2","unverified Restic oracle");
        let _held_oracle=oracle_file;
        const PW:&str="owned-restic-legacy-gui-password";
        let appdata=PathBuf::from(std::env::var_os("LOCALAPPDATA").context("disposable appdata required")?);
        let parent=appdata.join("CloudSyncFirstUseScratch");fs::create_dir_all(&parent)?;
        fn wait_for<T>(child:&mut std::process::Child,timeout:Duration,mut read:impl FnMut()->Option<T>)->Result<T>{
            let start=Instant::now();loop{if let Some(value)=read(){return Ok(value)}
                ensure!(child.try_wait()?.is_none(),"developer GUI stopped before required handshake");
                ensure!(start.elapsed()<timeout,"developer GUI handshake timed out; retain owned scope");
                std::thread::sleep(Duration::from_millis(100));}
        }
        fn row(state:&Path)->Result<(Vec<u8>,String,String)>{
            let db=rusqlite::Connection::open_with_flags(state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(db.query_row("SELECT owner,owner_b3,family FROM processor_family_binding WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?)
        }
        fn census(path:&Path)->Result<Vec<(PathBuf,Option<String>)>>{
            names(path)?.into_iter().map(|p|{let relative=p.strip_prefix(path)?.to_owned();let ty=fs::symlink_metadata(&p)?.file_type();
                ensure!(ty.is_file()||ty.is_dir(),"unexpected fixture repository entry");
                Ok((relative,if ty.is_file(){Some(model::digest(&fs::read(&p)?))}else{None}))}).collect()
        }
        fn write_new(path:&Path,bytes:&[u8])->Result<()>{let mut f=fs::OpenOptions::new().create_new(true).write(true).open(path)?;f.write_all(bytes)?;f.sync_all()?;Ok(())}
        for case in ["wrong-password","wrong-id","original"]{
            // Create ONLY the exact fresh scratch required by the existing C++
            // gate. The GUI validates its own actual SID, non-admin status,
            // KnownFolder and empty scratch before emitting a handshake.
            let requested=format!("dot-first-use-test-restic-legacy-{}",uuid::Uuid::new_v4().simple());
            let scratch=parent.join(&requested);fs::create_dir(&scratch)?;
            let mut gui=Command::new(&desktop).args(["--profile",&requested,"--first-use-restic-legacy-final-test"])
                .env("TEMP",&scratch).env("TMP",&scratch)
                .env("CLOUDSYNC_UI_TEST_RESULT",scratch.join("result.txt"))
                .env("CLOUDSYNC_UI_TEST_TRACE",scratch.join("trace.txt"))
                .env("CLOUDSYNC_OWNED_RESTIC_GUI_CASE",case).stdin(Stdio::null()).spawn()?;
            let request=wait_for(&mut gui,Duration::from_secs(60),||fs::read(scratch.join("restic-ui-request.json")).ok().and_then(|b|serde_json::from_slice::<serde_json::Value>(&b).ok()))?;
            let profile=request["profile"].as_str().context("fixture profile")?;
            ensure!(profile.starts_with("smoke-")&&profile.len()==38&&profile[6..].bytes().all(|b|b.is_ascii_hexdigit()),"unexpected smoke profile");
            let base=PathBuf::from(request["directory"].as_str().context("fixture directory")?).canonicalize()?;
            ensure!(base.parent()==Some(scratch.canonicalize()?.as_path())&&base.file_name().and_then(|n|n.to_str())==Some(format!("cloudsync-{profile}").as_str())&&fs::read_dir(&base)?.next().is_none(),"GUI did not supply its own fresh isolated appdata");
            let root=base.join("legacy-root");let state=base.join("legacy-index");let repository=base.join("legacy-repository");
            fs::create_dir(&root)?;
            let init_go=|repo:&Path|->Result<()>{let mut cmd=Command::new(&oracle);cmd.current_dir(&base).env_clear().env("RESTIC_PASSWORD",PW)
                .env("TEMP",&base).env("TMP",&base).env("USERPROFILE",&base).env("HOME",&base)
                .arg("--repo").arg(repo).args(["--no-cache","--no-lock","init","--repository-version","2"]);
                for key in ["SystemRoot","WINDIR","SystemDrive"]{if let Some(v)=std::env::var_os(key){cmd.env(key,v);}}
                let result=cmd.output()?;ensure!(result.status.success(),"owned Go Restic init failed: {}",String::from_utf8_lossy(&result.stderr));Ok(())};
            init_go(&repository)?;
            let cfg=config(&repository)?;let original=prove_standard_format(&cfg,PW)?.repository;
            // Only the verified fresh child directory is selected; never use the
            // real account's registry. The legacy rewrite is test-only.
            let saved=std::env::var_os("LOCALAPPDATA");std::env::set_var("LOCALAPPDATA",&base);
            let registry=Registry::user();match saved{Some(v)=>std::env::set_var("LOCALAPPDATA",v),None=>std::env::remove_var("LOCALAPPDATA")};let registry=registry?;
            let w=RegisteredWorkspaceRoute::preflight_in(registry.clone(),profile,&root,&state,&cfg,PW,true,true)?.open(&cfg,PW)?;
            {let db=cloudsync_engine::index::Index::open(&w.state.join("restic-workspace.db"),&w.root)?;persist_mounted_repository_binding(&db,&original,"owned-legacy-gui",None,None)?;}
            gate::forget_restic_format(&registry,profile,&w,&cfg)?;drop(w);
            ensure!(gate::restic_scope_lacks_format(&registry,profile,&root,&state,&cfg)?,"real old format scope unavailable");
            let registration=base.join("CloudSync").join("Workspaces").join(format!("{profile}.json"));let registration_before=fs::read(&registration)?;
            let before_row=row(&state)?;
            if case=="wrong-id"{fs::rename(&repository,base.join("original-kept"))?;init_go(&repository)?;
                ensure!(prove_standard_format(&cfg,PW)?.repository!=original,"independent repository ID expected");}
            let config_path=base.join("legacy-storage.json");let bytes=serde_json::to_vec(&serde_json::json!({"backend":"local","processor_family":"restic","options":{"root":repository.to_str().context("fixture repo path")?}}))?;write_new(&config_path,&bytes)?;
            let before=census(&repository)?;
            // Actual standalone product proof does not write the GUI config or
            // repository. Preserve the independent before/after object census.
            let proof=Command::new(desktop.with_file_name("cloudsync.exe")).env("LOCALAPPDATA",&base).env("RESTIC_PASSWORD",PW)
                .args(["--processor-family","restic","restic","--storage"]).arg(&config_path).arg("prove-format").output()?;
            ensure!(proof.status.success()&&(proof.stdout==b"restic_sha256\n"||proof.stdout==b"restic_sha256\r\n"),"actual companion proof failed");
            assert_eq!(census(&repository)?,before);assert_eq!(fs::read(&registration)?,registration_before);assert_eq!(row(&state)?,before_row);assert_eq!(fs::read(&config_path)?,bytes);
            write_new(&scratch.join("restic-ui-seeded"),b"seeded\n")?;
            if case=="original"{
                wait_for(&mut gui,Duration::from_secs(180),||scratch.join("restic-ui-mounted").is_file().then_some(()))?;
                ensure!(!gate::restic_scope_lacks_format(&registry,profile,&root,&state,&cfg)?,"GUI did not migrate original registered owner");
                assert_ne!(row(&state)?,before_row);assert_eq!(fs::read(&registration)?,registration_before);assert_eq!(fs::read(&config_path)?,bytes);
                let db=rusqlite::Connection::open_with_flags(state.join("restic-workspace.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
                let saved:String=db.query_row("SELECT value FROM meta WHERE key='restic_binding'",[],|r|r.get(0))?;
                assert_eq!(serde_json::from_str::<(String,String)>(&saved)?,(original.clone(),"owned-legacy-gui".into()));drop(db);
                write_new(&scratch.join("restic-ui-detach"),b"detach\n")?;
            }
            let start=Instant::now();let status=loop{if let Some(s)=gui.try_wait()?{break s}ensure!(start.elapsed()<Duration::from_secs(180),"GUI did not exit naturally; retain disposable scope");std::thread::sleep(Duration::from_millis(100));};
            let result=fs::read_to_string(scratch.join("result.txt"))?;
            ensure!(status.success()&&result.contains(if case=="original"{"PASS: Restic registered final stage=7"}else{"PASS: Restic registered final stage=5"}),"actual GUI {case} failed; retain scratch: {result}");
            assert_eq!(fs::read(&config_path)?,bytes);
            if case!="original"{assert_eq!(row(&state)?,before_row);assert_eq!(fs::read(&registration)?,registration_before);assert_eq!(census(&repository)?,before);assert!(gate::restic_scope_lacks_format(&registry,profile,&root,&state,&cfg)?);}
            // Independent root readback, actual unregister only via the real
            // positive detach. Preserve all scratch/evidence for QA inspection.
            cloudsync_engine::cloud::ensure_retirement_unregistered_root(&root)?;
            println!("RESTIC LEGACY GUI {case} actual result={result} scratch={}",scratch.display());
        }
        Ok(())
    }
    #[test]
    fn legacy_upgrade_rejects_unresolved_evidence_and_missing_local_root()->Result<()>{
        let d=tempfile::tempdir()?;let base=d.path().canonicalize()?;
        let (root,state,repository)=(base.join("files"),base.join("index"),base.join("repository"));
        fs::create_dir(&root)?;fs::write(root.join("a.txt"),b"kept")?;
        let storage=config(&repository)?;init_with_cheap_key(&storage,PASSWORD)?;
        let original=prove_standard_format(&storage,PASSWORD)?.repository;
        // Private / unset format configs are rejected directly without mutation.
        let mut native_cfg=storage.clone();
        native_cfg.restic_repository_format=Some(cloudsync_store::remote_store::ResticRepositoryFormat::NativeBlake3);
        assert!(prove_standard_format(&native_cfg,PASSWORD).is_err());
        let mut unset_cfg=storage.clone();unset_cfg.restic_repository_format=None;
        assert!(prove_standard_format(&unset_cfg,PASSWORD).is_err());
        // Register workspace, persist durable mounted binding, then regress to legacy scope.
        let registry=Registry::owned_fixture(&d)?;
        let route=|cfg:&Config,pw:&str,enroll|RegisteredWorkspaceRoute::preflight_in(registry.clone(),"old",&root,&state,cfg,pw,false,enroll);
        let w=route(&storage,PASSWORD,true)?.open(&storage,PASSWORD)?;
        {
            let db=cloudsync_engine::index::Index::open(&w.state.join("restic-workspace.db"),&w.root)?;
            persist_mounted_repository_binding(&db,&original,"old",None,None)?;
        }
        gate::forget_restic_format(&registry,"old",&w,&storage)?;drop(w);
        let lacks=||gate::restic_scope_lacks_format(&registry,"old",&root,&state,&storage);
        let prior_row=||->Result<(Vec<u8>,String,String)>{
            let conn=rusqlite::Connection::open_with_flags(state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(conn.query_row("SELECT owner,owner_b3,family FROM processor_family_binding WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?)
        };
        let original_row=prior_row()?;
        // Unresolved mount receipt (`restic_publish_pending`) must block migration without touching authority.
        {
            let w=Workspace::open(&root,&state)?;
            let db=cloudsync_engine::index::Index::open(&w.state.join("restic-workspace.db"),&w.root)?;
            db.db.execute("INSERT OR REPLACE INTO meta VALUES('restic_publish_pending','unknown-receipt')",[])?;
        }
        let err=route(&storage,PASSWORD,false).err().context("unresolved mount receipt accepted")?;
        assert!(format!("{err:#}").contains("previous Restic mount has unresolved evidence"));
        assert!(lacks()?);assert_eq!(prior_row()?,original_row);
        // Clear unresolved receipt, then verify missing Local root refuses without creating directory.
        {
            let w=Workspace::open(&root,&state)?;
            let db=cloudsync_engine::index::Index::open(&w.state.join("restic-workspace.db"),&w.root)?;
            db.db.execute("DELETE FROM meta WHERE key='restic_publish_pending'",[])?;
        }
        let kept=base.join("kept");fs::rename(&repository,&kept)?;
        assert!(!repository.exists());
        assert!(route(&storage,PASSWORD,false).is_err());
        assert!(!repository.exists(),"legacy upgrade must not recreate absent Local root");
        assert!(lacks()?);assert_eq!(prior_row()?,original_row);
        // Restore original repository A: migration succeeds and reopens cleanly.
        fs::rename(&kept,&repository)?;
        let w=route(&storage,PASSWORD,false)?.open(&storage,PASSWORD)?;drop(w);
        assert!(!lacks()?);
        route(&storage,PASSWORD,false)?.open(&storage,PASSWORD)?;Ok(())
    }
}

#[cfg(all(test,feature="owned-restic-hash-fixture"))]
mod owned_repository_hash_fixture {
    use super::*;
    use cloudsync_store::remote_store::ResticRepositoryFormat;

    fn config(path:&Path,format:ResticRepositoryFormat)->Result<Config>{
        Ok(serde_json::from_value(serde_json::json!({
            "backend":"local","processor_family":"restic","restic_repository_format":format,
            "options":{"root":path.to_str().context("fixture path encoding")?}
        }))?)
    }
    fn digest(path:&Path)->Result<(u64,String)>{
        let mut f=File::open(path)?;
        let mut h=blake3::Hasher::new();
        let mut total=0u64;
        let mut buf=vec![0;1024*1024];
        loop{let n=f.read(&mut buf)?;if n==0{break}h.update(&buf[..n]);total+=n as u64;}
        Ok((total,h.finalize().to_hex().to_string()))
    }
    fn audit_objects(root:&Path)->Result<serde_json::Value>{
        let mut rows=serde_json::Map::new();
        for kind in ["keys","snapshots","index","data"]{
            let mut leaves=Vec::new();
            for e in fs::read_dir(root.join(kind))?{
                let e=e?;
                if kind=="data"{
                    ensure!(e.file_type()?.is_dir(),"unexpected pack layout");
                    for file in fs::read_dir(e.path())?{
                        let f=file?;ensure!(f.file_type()?.is_file(),"nonfile pack");
                        leaves.push(f.path());
                    }
                }else{
                    ensure!(e.file_type()?.is_file(),"unexpected repository object layout");
                    leaves.push(e.path());
                }
            }
            let mut bytes=0u64;
            for p in &leaves{
                let (n,b3)=digest(p)?;
                assert_eq!(p.file_name().and_then(|n|n.to_str()),Some(b3.as_str()),"actual named stored object digest: {}",p.display());
                if kind=="data"{assert_eq!(p.parent().unwrap().file_name().and_then(|n|n.to_str()),Some(&b3[..2]));}
                bytes+=n;
            }
            assert!(!leaves.is_empty(),"no {kind} objects actually published");
            rows.insert(kind.into(),serde_json::json!({"objects":leaves.len(),"named_stored_bytes":bytes}));
        }
        Ok(serde_json::Value::Object(rows))
    }

    #[test]
    fn native_blake3_owned_512m_actual_repository_lifecycle()->Result<()>{
        const M:usize=1024*1024;
        const LEN:usize=512*M;
        let d=tempfile::tempdir()?;
        let (root,state,repo)=(d.path().join("source"),d.path().join("state"),d.path().join("repo"));
        fs::create_dir(&root)?;
        let cfg=config(&repo,ResticRepositoryFormat::NativeBlake3)?;
        let pw="owned-native-B3-repository-fixture";
        let mut src=File::create(root.join("large.bin"))?;
        let mut block=vec![0u8;M];
        let mut logical=blake3::Hasher::new();
        for ordinal in 0..512u64{
            // Deterministic, changing per MiB, bounded fixture memory.
            let mut x=ordinal+1;
            for part in block.chunks_exact_mut(8){
                x^=x<<13;x^=x>>7;x^=x<<17;part.copy_from_slice(&x.to_le_bytes());
            }
            src.write_all(&block)?;logical.update(&block);
        }
        src.sync_all()?;drop(src);
        let expected=logical.finalize().to_hex().to_string();
        fs::write(root.join("small.txt"),b"before")?;
        rc::reset_repository_hash_audit();
        init(&cfg,pw)?;
        let a=backup(&root,&state,&cfg,pw,"native-b3")?.context("missing first snapshot")?;
        assert!(backup(&root,&state,&cfg,pw,"native-b3")?.is_none(),"identical snapshot unexpectedly published");
        let w=Workspace::open(&root,&state)?;
        let session=Arc::new(Mutex::new(Session::open(&cfg,pw,None)?));
        fs::write(root.join("small.txt"),b"after")?;
        let changes=[("small.txt".to_owned(),false)].into_iter().collect();
        let b=backup_changed(&w,&cfg,"native-b3",session,&a.id,&changes)?.context("missing delta snapshot")?;
        publication::acknowledge(&w,&b.id)?;
        drop(w);
        let s=Session::open(&cfg,pw,None)?;
        let info=s.native_repository_info();
        assert_eq!(info.repository_format,ResticRepositoryFormat::NativeBlake3);
        assert_eq!(info.version,0x43534233);
        let v=s.entry_version(&b.id,"workspace/large.bin")?.context("missing large entry")?;
        let r=Reference::from_version(&info.repository,&v)?;
        assert_eq!(r.size,LEN as u64);
        assert!(s.verify_local(&r,&root.join("large.bin"))?);
        assert_eq!(s.read_range(&b.id,"workspace/large.bin",(LEN-M) as u64,M)?,block);
        assert_eq!(s.read_range(&a.id,"workspace/small.txt",0,6)?,b"before");
        assert_eq!(s.read_range(&b.id,"workspace/small.txt",0,5)?,b"after");
        let target=d.path().join("restore.bin");
        s.export(&b.id,"workspace/large.bin",&target)?;
        assert_eq!(digest(&target)?,(LEN as u64,expected.clone()));
        assert!(s.export(&b.id,"workspace/large.bin",&target).is_err());
        drop(s);
        check(&cfg,pw,true)?;
        let hashes=rc::repository_hash_audit();
        assert_eq!((hashes.sha256_oneshot,hashes.sha256_stream,hashes.sha256_bytes),(0,0,0),"native repository addressing must not invoke SHA256");
        assert!(hashes.blake3_oneshot>0&&hashes.blake3_stream>0&&hashes.blake3_bytes>=LEN as u64);
        let objects=audit_objects(&repo)?;
        println!("RESTIC-NATIVE-HASH {}",serde_json::json!({
            "logical_bytes":LEN,"logical_b3":expected,"repository":info.repository,
            "first_snapshot":a.id,"delta_snapshot":b.id,"stored_objects":objects,
            "sha256":{"oneshot":hashes.sha256_oneshot,"stream":hashes.sha256_stream,"bytes":hashes.sha256_bytes},
            "blake3":{"oneshot":hashes.blake3_oneshot,"stream":hashes.blake3_stream,"bytes":hashes.blake3_bytes}
        }));
        Ok(())
    }

    #[test]
    fn format_mismatch_denies_before_actual_repository_lock_or_mutation()->Result<()>{
        let d=tempfile::tempdir()?;
        let pw="owned-format-mismatch-fixture";
        for format in [ResticRepositoryFormat::NativeBlake3,ResticRepositoryFormat::ResticSha256]{
            let path=d.path().join(match format{ResticRepositoryFormat::NativeBlake3=>"native",ResticRepositoryFormat::ResticSha256=>"standard"});
            let good=config(&path,format)?;
            // Construct through the same actual repository engine, but without
            // creating the app's operation-lock namespace in advance.
            let store=good.open()?;
            let mut opts=ConfigOptions::default();opts.set_version=Some(2);
            repository(backend(&good,store)?,None)?.init(&credentials(pw)?,&KeyOptions::default(),&opts)?;
            assert!(!path.join("cloudsync").exists());
            let before=fs::read(path.join("config"))?;
            let other=match format{ResticRepositoryFormat::NativeBlake3=>ResticRepositoryFormat::ResticSha256,ResticRepositoryFormat::ResticSha256=>ResticRepositoryFormat::NativeBlake3};
            let wrong=config(&path,other)?;
            assert!(Session::open(&wrong,pw,None).is_err());
            assert!(check(&wrong,pw,false).is_err());
            assert!(init(&wrong,pw).is_err());
            assert!(!path.join("cloudsync").exists(),"foreign format mutated operation-lock namespace");
            assert_eq!(fs::read(path.join("config"))?,before);
            assert_eq!(Session::open(&good,pw,None)?.native_repository_info().repository_format,format);
        }
        Ok(())
    }
    /// External official tool is optional and executed only by an explicitly
    /// selected owned QA fixture. Its published archive signature is checked
    /// during tool provisioning; re-pin extracted executable bytes here.
    #[test]
    #[ignore="requires the independently signed official Restic v0.20.0 executable"]
    fn official_standard_interop_and_private_format_rejection()->Result<()>{
        use protocol_digest::{Digest,Sha256};
        use std::process::{Command,Stdio,Output};
        let exe=PathBuf::from(std::env::var_os("CLOUDSYNC_OWNED_RESTIC_ORACLE").context("explicit official oracle path required")?).canonicalize()?;
        #[cfg(windows)]
        let mut input={
            use std::os::windows::fs::OpenOptionsExt;
            fs::OpenOptions::new().read(true).share_mode(windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ).open(&exe)?
        };
        #[cfg(not(windows))]
        let mut input=File::open(&exe)?;
        let mut sha=Sha256::new();let mut buffer=vec![0u8;1024*1024];
        loop{let n=input.read(&mut buffer)?;if n==0{break}sha.update(&buffer[..n]);}
        ensure!(input.metadata()?.len()==40_002_560&&hex::encode(sha.finalize())=="2683eb2b061f11568b9132ac0242f183ba4b3a0ed7630f1186a57e889c82a0e2","official Restic executable differs from verified pinned release");
        // Retain the verified executable handle through every launch.
        let _verified_exe=input;
        let d=tempfile::tempdir()?;
        let pw="owned-synthetic-official-cross-check";
        let pwfile=d.path().join("password.txt");fs::write(&pwfile,pw)?;
        let run=|repo:&Path,args:&[&str],stdin:Option<&[u8]>|->Result<Output>{
            let mut cmd=Command::new(&exe);
            cmd.current_dir(d.path()).env_clear()
                .env("TEMP",d.path()).env("TMP",d.path()).env("TMPDIR",d.path())
                .env("USERPROFILE",d.path()).env("HOME",d.path())
                .arg("--repo").arg(repo).arg("--password-file").arg(&pwfile)
                .arg("--no-cache").arg("--no-lock").args(args)
                .stdin(if stdin.is_some(){Stdio::piped()}else{Stdio::null()})
                .stdout(Stdio::piped()).stderr(Stdio::piped());
            // Windows loader/system support only; no inherited RESTIC or
            // cloud-provider variables, tokens, configuration or user paths.
            for key in ["SystemRoot","WINDIR","SystemDrive"]{
                if let Some(value)=std::env::var_os(key){cmd.env(key,value);}
            }
            let mut child=cmd.spawn()?;
            if let Some(bytes)=stdin{
                child.stdin.take().context("official oracle stdin unavailable")?.write_all(bytes)?;
            }
            Ok(child.wait_with_output()?)
        };
        let successful=|out:Output,action:&str|->Result<Output>{
            ensure!(out.status.success(),"official {action} failed: {}",String::from_utf8_lossy(&out.stderr));
            println!("RESTIC-OFFICIAL {action} exit={}",out.status.code().unwrap_or(-1));
            Ok(out)
        };
        let root=d.path().join("source");let state=d.path().join("state");
        fs::create_dir(&root)?;
        let bytes:Vec<u8>=(0..1024*1024u64).map(|n|((n*71+n/256)%251)as u8).collect();
        fs::write(root.join("file.bin"),&bytes)?;
        let std_repo=d.path().join("cs-standard");
        let std_cfg=config(&std_repo,ResticRepositoryFormat::ResticSha256)?;
        init(&std_cfg,pw)?;
        let snapshot=backup(&root,&state,&std_cfg,pw,"official-interop")?.context("missing CS standard snapshot")?;
        let list=successful(run(&std_repo,&["snapshots","--json"],None)?,"CS standard snapshots")?;
        let snapshots:Vec<serde_json::Value>=serde_json::from_slice(&list.stdout)?;
        assert!(snapshots.iter().any(|s|s["id"]==snapshot.id));
        successful(run(&std_repo,&["check","--read-data"],None)?,"CS standard check")?;
        let target=d.path().join("official-restore");
        successful(run(&std_repo,&["restore",&snapshot.id,"--target",target.to_str().context("fixture target")?],None)?,"CS standard restore")?;
        assert_eq!(digest(&target.join("workspace/file.bin"))?,(bytes.len()as u64,blake3::hash(&bytes).to_hex().to_string()));

        let official_repo=d.path().join("official-standard");
        successful(run(&official_repo,&["init","--repository-version","2"],None)?,"official standard init")?;
        successful(run(&official_repo,&["backup","--stdin","--stdin-filename","official.bin"],Some(&bytes))?,"official standard backup")?;
        let list=successful(run(&official_repo,&["snapshots","--json"],None)?,"official standard snapshots")?;
        let snapshots:Vec<serde_json::Value>=serde_json::from_slice(&list.stdout)?;
        assert_eq!(snapshots.len(),1);
        let id=snapshots[0]["id"].as_str().context("official snapshot ID")?;
        let cfg=config(&official_repo,ResticRepositoryFormat::ResticSha256)?;
        let s=Session::open(&cfg,pw,None)?;
        assert_eq!(s.native_repository_info().repository_format,ResticRepositoryFormat::ResticSha256);
        assert_eq!(s.read_range(id,"official.bin",0,bytes.len())?,bytes);
        let restored=d.path().join("cs-restore.bin");
        s.export(id,"official.bin",&restored)?;
        assert_eq!(digest(&restored)?,(bytes.len() as u64,blake3::hash(&bytes).to_hex().to_string()));
        drop(s);
        check(&cfg,pw,true)?;

        fn census(root:&Path)->Result<std::collections::BTreeMap<PathBuf,Option<(u64,String)>>>{
            fn visit(base:&Path,path:&Path,out:&mut std::collections::BTreeMap<PathBuf,Option<(u64,String)>>)->Result<()>{
                for entry in fs::read_dir(path)?{
                    let entry=entry?;let p=entry.path();let kind=entry.file_type()?;
                    if kind.is_dir(){out.insert(p.strip_prefix(base)?.to_owned(),None);visit(base,&p,out)?;}else{
                        ensure!(kind.is_file(),"unexpected nonordinary fixture entry");
                        out.insert(p.strip_prefix(base)?.to_owned(),Some(digest(&p)?));
                    }
                }
                Ok(())
            }
            let mut result=std::collections::BTreeMap::new();
            visit(root,root,&mut result)?;Ok(result)
        }
        let native_repo=d.path().join("cs-native");
        let ncfg=config(&native_repo,ResticRepositoryFormat::NativeBlake3)?;
        init(&ncfg,pw)?;
        let n=backup(&root,&d.path().join("native-state"),&ncfg,pw,"native-reject")?.context("missing native snapshot")?;
        assert_eq!(Session::open(&ncfg,pw,None)?.read_range(&n.id,"workspace/file.bin",0,bytes.len())?,bytes);
        let before=census(&native_repo)?;
        let denial=run(&native_repo,&["snapshots","--json"],None)?;
        ensure!(!denial.status.success(),"official standard Restic admitted private native BLAKE3 repository");
        assert_eq!(census(&native_repo)?,before,"official negative mutated repository objects");
        println!("RESTIC-OFFICIAL native denied exit={} unchanged_objects={} {}",denial.status.code().unwrap_or(-1),before.len(),String::from_utf8_lossy(&denial.stderr));
        Ok(())
    }
}