/* Explicit live qualification for the first owned local S3 fixture only.
   No ordinary sync activation, no fallback, no deletion/replay. */
use crate::remote_store::OpenDirectStore;
use super::*;
use cloudsync_base::allow_roots::Binding;
use crate::remote_store::{Store,s3_data_pack_scope::Condition,direct_s3_pack_split::{s3_active_qualification_put_once,s3_active_qualification_get_full_once,s3_active_qualification_get_range_206_once,ConditionalPutOutcome,ConditionalReadError}};
use futures_util::StreamExt;
use opendal::Operator;
use std::sync::Arc;
use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_WRITE;

#[path="direct_s3_physical_journal_v2.rs"]
mod physical_v2;
use physical_v2::{PhysicalJournalV2,PhaseV2};
#[doc(hidden)] pub use physical_v2::{ActiveS3GrantV2,qualify_owned_loopback_v2,PhysicalWitnessRef,CatalogCreatedWitness,
    SessionPlannedWitness,SessionCreatedWitness,DispatchArmedWitness,PublicationVerifiedWitness,HostAckWitness,ReadonlyS3ProcessorGrant,ReadonlySessionWitness,CurrentDirectV2Layout,DirectV2ProjectionAnchor,DirectV2AnchorRole};

const JOURNAL:&str="direct-s3-qualification-v1.intent";
const OWNER_KEY:&str=".cloudsync-direct/processor-v1/owner";
const MAX_JOURNAL:u64=64*1024;
const BODY1:&[u8]=b"cloudsync-s3-qualification-generation-one";
const BODY2:&[u8]=b"cloudsync-s3-qualification-generation-two-longer";
const RIVAL:&[u8]=b"cloudsync-s3-qualification-rival";

fn literal_fixture_config(config:&Config)->Result<(String,String)>{
    ensure!(config.backend=="s3"&&config.credentials.is_empty(),"explicit local S3 fixture configuration required");
    ensure!(config.options.keys().all(|k|matches!(k.as_str(),"endpoint"|"bucket"|"root"|"region"|"access_key_id"|"secret_access_key")),
        "unqualified S3 routing options refused");
    let endpoint=config.options.get("endpoint").context("literal fixture endpoint required")?;
    let url=reqwest::Url::parse(endpoint)?;
    ensure!(url.scheme()=="http"&&url.host_str()==Some("127.0.0.1")&&url.port().is_some()&&url.path()=="/"
        &&url.username().is_empty()&&url.password().is_none()&&url.query().is_none()&&url.fragment().is_none(),
        "only explicitly owned literal loopback S3 fixture admitted");
    ensure!(url.as_str()==format!("http://127.0.0.1:{}/",url.port().unwrap())
        &&endpoint==&format!("http://127.0.0.1:{}",url.port().unwrap()),"noncanonical fixture endpoint refused");
    let bucket=config.options.get("bucket").context("literal bucket required")?;
    ensure!((3..=63).contains(&bucket.len())&&bucket.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')&&!bucket.starts_with('-')&&!bucket.ends_with('-'),
        "fixture bucket not canonical");
    let root=config.options.get("root").context("literal prefix required")?;
    ensure!(root.len()>2&&root.len()<=512&&root.starts_with('/')&&root.ends_with('/')&&!root.contains("//")
        &&root[1..root.len()-1].split('/').all(|p|!p.is_empty()&&p!="."&&p!=".."&&p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))),
        "fixture requires non-root canonical dedicated prefix");
    ensure!(config.options.get("region").is_some_and(|x|x=="us-east-1")&&config.options.get("access_key_id").is_some_and(|x|x=="fixture-access")
        &&config.options.get("secret_access_key").is_some_and(|x|x=="fixture-secret"),"explicit synthetic fixture identity required");
    Ok((bucket.clone(),root.clone()))
}

fn existing_exclusive_lock(path:&Path)->Result<File>{
    let m=fs::symlink_metadata(path)?;resident(&m)?;ensure!(m.is_file()&&m.len()==0,"existing qualification lock required");
    let prior=security::identity(path,false)?;
    let f=OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
    fs2::FileExt::try_lock_exclusive(&f).context("draft is already owned")?;
    ensure!(lock_id(&f,path)?==prior,"existing draft lock changed");Ok(f)
}
fn open_exclusive_draft(root:&Path,state:&Path,storage:&Path,reviewed:&str)->Result<LocalDraftRequalification>{
    let root=DirectoryFence::open(root)?;let state=DirectoryFence::open(state)?;scope(&root,&state)?;
    let storage=std::path::absolute(storage)?;let destination=read_config(&storage,&root.path,&state.path)?;
    let held_work=DirectoryFence::open(&root.path.join(model::WORK))?;
    let a=existing_exclusive_lock(&held_work.path.join("instance.lock"))?;
    let b=existing_exclusive_lock(&state.path.join("instance.lock"))?;
    held_work.verify()?;let layout=LockLayout::new(&root,&state,(a,b))?;
    let intent=IntentProof::inspect(&root,&state,&layout,&destination)?;
    let(database,draft)=open_held_draft(&root,&state,&layout,&intent,&state.path.join(LEAF),destination,None)?;
    let scope_digest=digest(&raw_record(&draft)?);ensure!(scope_digest==reviewed,"reviewed draft scope changed");
    let(database_extent,database_digest)=held_database_digest(&database)?;
    let out=LocalDraftRequalification{root,state,layout,intent,database,draft,storage,scope_digest,database_extent,database_digest};
    out.verify()?;Ok(out)
}
struct HeldFixtureConfig{config:Config,parent:DirectoryFence,path:PathBuf,file:File,id:String,raw_digest:String}
impl HeldFixtureConfig{
    fn open(owner:&LocalDraftRequalification)->Result<Self>{
        let parent=DirectoryFence::open(owner.storage.parent().context("storage parent")?)?;
        let path=parent.path.join(owner.storage.file_name().context("storage leaf")?);
        ensure!(separated(&path,&owner.root.path)&&separated(&path,&owner.state.path),"fixture storage path overlaps draft");
        let m=fs::symlink_metadata(&path)?;resident(&m)?;ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_CONFIG,"fixture config extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let id=security::locked_id(&file)?;resident(&file.metadata()?)?;security::locked_path_matches(&file,&path)?;
        let mut raw=Vec::new();(&mut file).take(MAX_CONFIG+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"fixture config changed");
        let config:Config=serde_json::from_slice(&raw)?;
        ensure!(config.destination_fingerprint()?==owner.draft.destination_digest,"fixture effective destination changed");
        let out=Self{config,parent,path,file,id,raw_digest:digest(&raw)};out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.parent.verify()?;resident(&self.file.metadata()?)?;security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::locked_id(&self.file)?==self.id,"fixture config identity changed");
        let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();f.take(MAX_CONFIG+1).read_to_end(&mut raw)?;
        ensure!(!raw.is_empty()&&raw.len() as u64<=MAX_CONFIG&&digest(&raw)==self.raw_digest,"fixture config changed");Ok(())
    }
}

// Physical CREATE_NEW, append and sync before every attempted provider write.
// Unknown result is terminal for this journal; no reopen/re-arm path exists.
struct AttemptJournal{dir:DirectoryFence,file:File,id:String,raw:Vec<u8>,sequence:u32,sealed:bool}
impl AttemptJournal{
    fn create_empty(dir:DirectoryFence)->Result<Self>{
        security::private_dir(&dir.path)?;dir.verify()?;exact_names(&dir.path,&[])?;
        let path=dir.path.join(JOURNAL);
        let file=security::create_direct_s3_qualification_journal(&path)?;
        let id=security::locked_id(&file)?;security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        let out=Self{dir,file,id,raw:Vec::new(),sequence:0,sealed:false};out.verify()?;Ok(out)
    }
    fn inspect_sealed(dir:DirectoryFence)->Result<Self>{
        security::private_dir(&dir.path)?;dir.verify()?;exact_names(&dir.path,&[JOURNAL])?;
        let path=dir.path.join(JOURNAL);
        let m=fs::symlink_metadata(&path)?;resident(&m)?;ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_JOURNAL,"qualification journal extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let id=security::locked_id(&file)?;security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        let mut raw=Vec::new();(&mut file).take(MAX_JOURNAL+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"qualification journal extent changed");
        let out=Self{dir,file,id,raw,sequence:12,sealed:true};out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.dir.verify()?;security::private_dir(&self.dir.path)?;exact_names(&self.dir.path,&[JOURNAL])?;
        let path=self.dir.path.join(JOURNAL);resident(&self.file.metadata()?)?;security::private_file_locked(&self.file)?;
        ensure!(security::locked_id(&self.file)?==self.id&&self.file.metadata()?.len()==self.raw.len() as u64,"qualification journal drift");
        security::locked_path_matches(&self.file,&path)?;
        let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;let mut bytes=Vec::new();f.take(MAX_JOURNAL+1).read_to_end(&mut bytes)?;
        ensure!(bytes==self.raw,"qualification journal bytes changed");Ok(())
    }
    fn append(&mut self,phase:&str,fact:serde_json::Value)->Result<()>{
        ensure!(!self.sealed,"qualification journal already sealed");self.verify()?;
        let mut record=serde_json::to_vec(&serde_json::json!({"sequence":self.sequence,"previous":digest(&self.raw),"phase":phase,"fact":fact}))?;
        record.push(b'\n');ensure!(self.raw.len()+record.len()<=MAX_JOURNAL as usize,"qualification journal limit");
        self.file.seek(SeekFrom::End(0))?;self.file.write_all(&record)?;self.file.sync_all()?;
        self.raw.extend(record);self.sequence=self.sequence.checked_add(1).context("journal sequence")?;self.verify()
    }
}
fn parts(store:&Store)->Result<(&Operator,&tokio::runtime::Runtime)>{
    let Store::Remote{op,runtime,..}=store else{anyhow::bail!("S3 operator required")};
    Ok((op,runtime.as_ref()))
}
fn complete_census(store:&Store,expected:&[&str])->Result<()>{
    let(op,rt)=parts(store)?;
    let security=store.remote_http_security().context("S3 connection policy unavailable")?;
    let client=crate::remote_store::storage_http_builder(security).no_proxy().connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(15)).build()?;
    let isolated=op.clone().with_context(opendal::OperationContext::new().with_http_transport(
        opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client))));
    let found=cloudsync_transfer_io::wait_on(rt, async{tokio::time::timeout(std::time::Duration::from_secs(20),async{
        let mut listing=isolated.lister_with("").recursive(true).await?;
        let mut found=Vec::new();
        while let Some(entry)=listing.next().await{
            let entry=entry?;
            if found.len()>=expected.len()+1{return Ok::<_,opendal::Error>(None)}
            found.push(entry.path().to_owned());
        }
        Ok(Some(found))
    }).await})??.context("bounded qualification census not complete")?;
    let got=found.iter().map(String::as_str).collect::<std::collections::BTreeSet<_>>();
    let want=expected.iter().copied().collect::<std::collections::BTreeSet<_>>();
    ensure!(got==want&&found.len()==expected.len(),"dedicated S3 prefix census not exact");Ok(())
}
struct CatalogOwner{dir:DirectoryFence,file:File,id:String,raw:Vec<u8>,db_v2:bool,sessions:std::sync::Mutex<std::collections::BTreeMap<String,String>>}
impl CatalogOwner{
    fn create(dir:DirectoryFence,scope:&str,owner:&str,epoch:&str,physical_anchor:Option<(&str,&str)>)->Result<Self>{
        security::private_dir(&dir.path)?;dir.verify()?;exact_names(&dir.path,&[])?;
        let path=dir.path.join(INTENT);let mut file=security::create_direct_s3_enrollment_intent(&path)?;
        let raw=if let Some((physical_dir,physical_journal))=physical_anchor{
            serde_json::to_vec(&serde_json::json!({"schema":2,"phase":"processor_catalog_owner_v2","scope":scope,"owner":owner,"epoch":epoch,"physical_dir":physical_dir,"physical_journal":physical_journal}))?
        }else{serde_json::to_vec(&serde_json::json!({"schema":1,"phase":"processor_catalog_owner","scope":scope,"owner":owner,"epoch":epoch}))?};
        file.write_all(&raw)?;file.sync_all()?;
        let id=security::locked_id(&file)?;let out=Self{dir,file,id,raw,db_v2:physical_anchor.is_some(),sessions:Default::default()};out.verify()?;Ok(out)
    }
    fn inspect_prepublication(dir:DirectoryFence,scope:&str)->Result<(Self,String,String)>{
        dir.verify()?;security::private_dir(&dir.path)?;
        // No catalog DB is even admitted by name: a later host owner must
        // independently prove its idle/receipt contract before data reopen.
        exact_names(&dir.path,&[INTENT])?;
        let path=dir.path.join(INTENT);let m=fs::symlink_metadata(&path)?;resident(&m)?;
        ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_RECORD as u64,"catalog owner extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let id=security::locked_id(&file)?;security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        let mut raw=Vec::new();(&mut file).take(MAX_RECORD as u64+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"catalog owner extent changed");
        let v:serde_json::Value=serde_json::from_slice(&raw)?;
        let owner=v.get("owner").and_then(serde_json::Value::as_str).context("catalog owner identity")?.to_owned();
        let epoch=v.get("epoch").and_then(serde_json::Value::as_str).context("catalog epoch")?.to_owned();
        ensure!(model::valid_hash(&owner)&&model::valid_hash(&epoch)&&raw==serde_json::to_vec(&serde_json::json!({"schema":1,"phase":"processor_catalog_owner","scope":scope,"owner":owner,"epoch":epoch}))?,
            "catalog owner canonical scope mismatch");
        let out=Self{dir,file,id,raw,db_v2:false,sessions:Default::default()};out.verify()?;Ok((out,owner,epoch))
    }
    fn verify(&self)->Result<()>{
        self.dir.verify()?;security::private_dir(&self.dir.path)?;
        let path=self.dir.path.join(INTENT);resident(&self.file.metadata()?)?;security::private_file_locked(&self.file)?;
        ensure!(security::locked_id(&self.file)?==self.id&&self.file.metadata()?.len()==self.raw.len() as u64,"active catalog owner changed");
        security::locked_path_matches(&self.file,&path)?;
        let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;let mut bytes=Vec::new();f.take(MAX_RECORD as u64+1).read_to_end(&mut bytes)?;
        ensure!(bytes==self.raw,"active catalog owner bytes changed");
        let sessions=self.sessions.lock().map_err(|_|anyhow::anyhow!("active catalog sessions poisoned"))?;
        for entry in fs::read_dir(&self.dir.path)?{
            let entry=entry?;let name=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("unknown catalog entry"))?;
            let m=fs::symlink_metadata(entry.path())?;resident(&m)?;
            let db_name=if self.db_v2{matches!(name.as_str(),"ordinary-processor-catalog-v2.sqlite"|"ordinary-processor-catalog-v2.sqlite-journal")}
                else{matches!(name.as_str(),"ordinary-processor-catalog-v1.sqlite"|"ordinary-processor-catalog-v1.sqlite-journal"|"ordinary-processor-catalog-v1.sqlite-wal"|"ordinary-processor-catalog-v1.sqlite-shm")};
            if name==INTENT||db_name{
                ensure!(m.is_file(),"active catalog file role changed");
            }else{
                let id=sessions.get(&name).context("unrecognized active catalog child")?;
                ensure!(m.is_dir()&&security::identity(&entry.path(),true)?==*id,"active catalog session child changed");
                security::private_dir(&entry.path())?;
            }
        }
        for(name,id)in sessions.iter(){ensure!(security::identity(&self.dir.path.join(name),true)?==*id,"active catalog session missing");}
        Ok(())
    }
}
fn qualification_scope_fields(owner:&LocalDraftRequalification,config:&HeldFixtureConfig,journal:&AttemptJournal,catalog_dir_id:&str,catalog_id:&str)->Result<String>{
    Ok(digest(&serde_json::to_vec(&(&owner.scope_digest,&owner.database_digest,&config.id,&config.raw_digest,
        &journal.dir.id,&journal.id,catalog_dir_id,catalog_id))?))
}
fn qualification_scope(owner:&LocalDraftRequalification,config:&HeldFixtureConfig,journal:&AttemptJournal,catalog:&CatalogOwner)->Result<String>{
    qualification_scope_fields(owner,config,journal,&catalog.dir.id,&catalog.id)
}
fn owner_record(owner:&LocalDraftRequalification,binding:&Binding,scope:&str,incarnation:&str,epoch:&str)->Result<Vec<u8>>{
    let raw=serde_json::to_vec(&serde_json::json!({"schema":1,"draft":owner.scope_digest,"destination":owner.draft.destination_digest,
        "local_database":owner.database_digest,"qualification_scope":scope,"binding":binding,"owner":incarnation,"epoch":epoch}))?;
    ensure!(raw.len()<=4096,"owner record extent");Ok(raw)
}
#[doc(hidden)] pub struct ActiveS3Grant{
    owner:LocalDraftRequalification,config:HeldFixtureConfig,journal:AttemptJournal,catalog:CatalogOwner,
    store:Store,binding:Binding,owner_bytes:Vec<u8>,owner_etag:String,owner_incarnation:String,remote_epoch:String,
    bucket:String,prefix:String,
}
impl ActiveS3Grant{
    fn local_verify(&self)->Result<()>{
        self.owner.verify()?;self.config.verify()?;self.journal.verify()?;self.catalog.verify()?;
        let (op,_)=parts(&self.store)?;
        ensure!(op.info().scheme()=="s3"&&op.info().root()==self.prefix&&op.info().name()==self.bucket,"effective S3 operator changed");
        Ok(())
    }
    pub(crate) fn verify(&self)->Result<()>{
        self.local_verify()?;let(op,rt)=parts(&self.store)?;
    let security=(&self.store).remote_http_security().context("S3 connection policy unavailable")?;
        let got=s3_active_qualification_get_full_once(op,security,rt,OWNER_KEY,&self.owner_etag,4096,Some(self.owner_bytes.len() as u64),Some(&digest(&self.owner_bytes)))
            .map_err(|_|anyhow::anyhow!("current dedicated S3 owner not verified"))?;
        ensure!(got==self.owner_bytes,"dedicated owner changed");self.local_verify()
    }
    pub(crate) fn binding(&self)->&Binding{&self.binding}
    pub(crate) fn root_path(&self)->Result<&Path>{self.local_verify()?;Ok(&self.owner.root.path)}
    pub(crate) fn catalog_state(&self)->Result<&Path>{self.local_verify()?;Ok(&self.catalog.dir.path)}
    pub(crate) fn qualification_digest(&self)->Result<String>{self.local_verify()?;Ok(digest(&self.journal.raw))}
    // A new per-logical session is CREATE_NEW only, never a generic directory
    // supplied by the caller; an occupied location is HOLD.
    pub(crate) fn create_session_state(&self,kind:&str,logical:&str)->Result<PathBuf>{
        ensure!(matches!(kind,"pack"|"split"),"session kind required");self.verify()?;let repo=self.repository_id(kind,logical)?;
        let p=self.catalog.dir.path.join(format!("session-{kind}-{repo}"));
        security::create_private(&p)?;
        let id=security::identity(&p,true)?;
        let name=p.file_name().and_then(|n|n.to_str()).context("session name")?.to_owned();
        ensure!(self.catalog.sessions.lock().map_err(|_|anyhow::anyhow!("catalog session lock"))?.insert(name,id).is_none(),"session path already registered");
        self.catalog.verify()?;
        ensure!(fs::read_dir(&p)?.next().is_none(),"new session state not empty");Ok(p)
    }
    pub(crate) fn owner_incarnation(&self)->&str{&self.owner_incarnation}
    pub(crate) fn remote_epoch(&self)->&str{&self.remote_epoch}
    pub(crate) fn repository_id(&self,kind:&str,logical:&str)->Result<String>{
        ensure!(matches!(kind,"pack"|"split"|"logical"|"directory"|"parent")&&(model::valid_path(logical)||logical.is_empty()&&matches!(kind,"pack"|"directory"|"parent")),"exact logical processor path required");
        self.local_verify()?;
        Ok(digest(&serde_json::to_vec(&(self.owner_incarnation.as_str(),self.remote_epoch.as_str(),kind,logical))?))
    }
    pub(crate) fn store(&self)->Result<Store>{self.verify()?;Ok(self.store.clone())}
    fn arm(&mut self,step:&str,key:&str,condition:&str,body:&[u8])->Result<()>{self.verify()?;self.journal.append("armed",serde_json::json!({"step":step,"key":key,"condition":condition,"bytes":body.len(),"digest":digest(body)}))}
    fn observe(&mut self,step:&str,fact:serde_json::Value)->Result<()>{self.verify()?;self.journal.append("observed",serde_json::json!({"step":step,"result":fact}))}
}

// Explicit entry for a dedicated *owned local fixture*. No external endpoints
// or saved credentials are admitted. A successful grant owns both exclusive
// shared-lock-domain handles and all local receipt/draft fences.
#[doc(hidden)] pub fn qualify_owned_loopback_draft(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,reviewed:&str,explicit:bool)->Result<Arc<ActiveS3Grant>>{
    let(grant,physical)=qualify_owned_loopback_draft_scoped(root,state,storage,journal_state,catalog_state,None,reviewed,explicit)?;
    ensure!(physical.is_none(),"unexpected v2 qualification state");Ok(grant)
}
fn qualify_owned_loopback_draft_scoped(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:Option<&Path>,reviewed:&str,explicit:bool)->Result<(Arc<ActiveS3Grant>,Option<PhysicalJournalV2>)>{
    ensure!(explicit&&reviewed.len()==64,"explicit reviewed local fixture qualification required");
    let owner=open_exclusive_draft(root,state,storage,reviewed)?;
    let config=HeldFixtureConfig::open(&owner)?;
    let(bucket,prefix)=literal_fixture_config(&config.config)?;
    let journal_dir=DirectoryFence::open(journal_state)?;
    let catalog_dir=DirectoryFence::open(catalog_state)?;
    ensure!(separated(&catalog_dir.path,&owner.root.path)&&separated(&catalog_dir.path,&owner.state.path)
        &&separated(&catalog_dir.path,&config.path)&&separated(&catalog_dir.path,&journal_dir.path),"active catalog scope overlaps draft/config/journal");
    security::private_dir(&catalog_dir.path)?;exact_names(&catalog_dir.path,&[])?;
    ensure!(separated(&journal_dir.path,&owner.root.path)&&separated(&journal_dir.path,&owner.state.path)
        &&separated(&journal_dir.path,&config.path),"qualification journal scope overlaps draft/config");
    let nonce=model::new_id();let owner_incarnation=digest(nonce.as_bytes());let remote_epoch=digest(model::new_id().as_bytes());
    let binding=Binding::new("direct-s3",&owner.draft.destination_digest,&owner.scope_digest).map_err(|_|anyhow::anyhow!("dedicated binding"))?;
    // New v2 state is explicitly selected and physically independent. Its
    // CREATE_NEW journal identity precedes and is bound into the first owner CAS.
    let mut physical=if let Some(path)=physical_state{
        let dir=DirectoryFence::open(path)?;
        for other in [&owner.root.path,&owner.state.path,&config.path,&journal_dir.path,&catalog_dir.path]{
            ensure!(separated(&dir.path,other),"v2 physical journal scope overlaps selected owner");
        }
        Some(PhysicalJournalV2::create_before_qualification(dir)?)
    }else{None};
    let anchor=physical.as_ref().map(|p|p.anchor_ids()).transpose()?;
    let catalog=CatalogOwner::create(catalog_dir,&owner.scope_digest,&owner_incarnation,&remote_epoch,anchor)?;
    let mut journal=AttemptJournal::create_empty(journal_dir)?;
    let v1_scope=qualification_scope(&owner,&config,&journal,&catalog)?;
    let journal_scope=if let Some((dir,fid))=anchor{digest(&serde_json::to_vec(&("direct-s3-physical-v2",&v1_scope,dir,fid))?)}else{v1_scope};
    let owner_bytes=if let Some((dir,fid))=anchor{
        let raw=serde_json::to_vec(&serde_json::json!({"schema":2,"draft":owner.scope_digest,"destination":owner.draft.destination_digest,
            "local_database":owner.database_digest,"qualification_scope":journal_scope,"binding":binding,"owner":owner_incarnation,
            "epoch":remote_epoch,"physical_dir":dir,"physical_journal":fid}))?;
        ensure!(raw.len()<=4096,"v2 owner record extent");raw
    }else{owner_record(&owner,&binding,&journal_scope,&owner_incarnation,&remote_epoch)?};
    journal.append("prepared",serde_json::json!({"reviewed":reviewed,"scope":journal_scope,"nonce":nonce}))?;
    let store=config.config.open_direct()?;
    let(op,rt)=parts(&store)?;
    let security=(&store).remote_http_security().context("S3 connection policy unavailable")?;
    ensure!(op.info().scheme()=="s3"&&op.info().root()==prefix&&op.info().name()==bucket,"effective fixture S3 scope mismatch");
    complete_census(&store,&[])?;owner.verify()?;config.verify()?;
    if let Some(p)=physical.as_ref(){p.anchor_ids()?;}
    journal.append("armed",serde_json::json!({"step":"owner_create","key":OWNER_KEY,"condition":"If-None-Match:*","bytes":owner_bytes.len(),"digest":digest(&owner_bytes)}))?;
    let (owner_status,owner_etag)=match s3_active_qualification_put_once(op,security,rt,OWNER_KEY,&owner_bytes,&Condition::IfNoneMatchStar)?{
        ConditionalPutOutcome::Committed{status,etag}=>(status,etag),_=>anyhow::bail!("dedicated owner creation refused")
    };
    let mut grant=ActiveS3Grant{owner,config,journal,catalog,store,binding,owner_bytes,owner_etag,owner_incarnation,remote_epoch,bucket,prefix};
    grant.observe("owner_create",serde_json::json!({"status":owner_status,"etag":grant.owner_etag,"digest":digest(&grant.owner_bytes)}))?;complete_census(&grant.store,&[OWNER_KEY])?;
    let key=format!(".cloudsync-direct/processor-v1/probe/{nonce}/object");
    grant.arm("probe_create",&key,"If-None-Match:*",BODY1)?;
    let(op,rt)=parts(&grant.store)?;
    let security=(&grant.store).remote_http_security().context("S3 connection policy unavailable")?;
    let (status1,tag1)=match s3_active_qualification_put_once(op,security,rt,&key,BODY1,&Condition::IfNoneMatchStar)?{ConditionalPutOutcome::Committed{status,etag}=>(status,etag),_=>anyhow::bail!("fresh probe not created")};
    grant.observe("probe_create",serde_json::json!({"status":status1,"etag":tag1,"digest":digest(BODY1)}))?;
    grant.arm("probe_occupied_create",&key,"If-None-Match:*",RIVAL)?;
    let(op,rt)=parts(&grant.store)?;
    let security=(&grant.store).remote_http_security().context("S3 connection policy unavailable")?;
    ensure!(matches!(s3_active_qualification_put_once(op,security,rt,&key,RIVAL,&Condition::IfNoneMatchStar)?,ConditionalPutOutcome::PreconditionFailed{status:412}),"occupied create not rejected");
    let got=s3_active_qualification_get_full_once(op,security,rt,&key,&tag1,1024,Some(BODY1.len() as u64),Some(&digest(BODY1))).map_err(|_|anyhow::anyhow!("probe v1 current proof"))?;
    ensure!(got==BODY1,"probe v1 bytes");grant.observe("probe_occupied_create",serde_json::json!({"status":412,"unchanged_etag":tag1,"digest":digest(BODY1)}))?;
    grant.arm("probe_update",&key,&format!("If-Match:{tag1}"),BODY2)?;
    let(op,rt)=parts(&grant.store)?;
    let security=(&grant.store).remote_http_security().context("S3 connection policy unavailable")?;
    let (status2,tag2)=match s3_active_qualification_put_once(op,security,rt,&key,BODY2,&Condition::IfMatch(tag1.clone()))?{ConditionalPutOutcome::Committed{status,etag}=>(status,etag),_=>anyhow::bail!("conditional update refused")};
    ensure!(tag2!=tag1,"reused probe validator");grant.observe("probe_update",serde_json::json!({"status":status2,"etag":tag2,"digest":digest(BODY2)}))?;
    grant.arm("probe_stale_update",&key,&format!("If-Match:{tag1}"),RIVAL)?;
    let(op,rt)=parts(&grant.store)?;
    let security=(&grant.store).remote_http_security().context("S3 connection policy unavailable")?;
    ensure!(matches!(s3_active_qualification_put_once(op,security,rt,&key,RIVAL,&Condition::IfMatch(tag1.clone()))?,ConditionalPutOutcome::PreconditionFailed{status:412}),"stale update not rejected");
    let got=s3_active_qualification_get_full_once(op,security,rt,&key,&tag2,1024,Some(BODY2.len() as u64),Some(&digest(BODY2))).map_err(|_|anyhow::anyhow!("probe v2 current proof"))?;
    ensure!(got==BODY2,"probe v2 bytes");
    let expected=&BODY2[8..28];
    let(got,receipt)=s3_active_qualification_get_range_206_once(op,security,rt,&key,&tag2,8,20,BODY2.len() as u64,Some(&digest(expected)),None)
        .map_err(|_|anyhow::anyhow!("probe range verification"))?;
    ensure!(got==expected&&receipt.etag==tag2,"probe range bytes/validator");
    ensure!(matches!(s3_active_qualification_get_range_206_once(op,security,rt,&key,&tag1,8,20,BODY2.len() as u64,None,None),Err(ConditionalReadError::PreconditionFailed412)),"stale range not rejected");
    grant.observe("probe_stale_update",serde_json::json!({"status":412,"unchanged_etag":tag2,"digest":digest(BODY2),"range_receipt":receipt,"stale_range_status":412}))?;
    complete_census(&grant.store,&[OWNER_KEY,key.as_str()])?;
    grant.verify()?;grant.journal.append("qualified",serde_json::json!({"owner":grant.owner_etag,"probe":key,"validator":tag2,"no_replay":true,"probe_retained":true}))?;
    grant.journal.sealed=true;grant.verify()?;
    if let Some(p)=physical.as_mut(){
        let(dir,fid)=p.anchor_ids()?;let fact=serde_json::json!({"owner":grant.owner_incarnation,"epoch":grant.remote_epoch,
            "binding":grant.binding,"owner_etag":grant.owner_etag,"owner_digest":digest(&grant.owner_bytes),
            "qualification_journal_id":grant.journal.id,"qualification_journal_digest":digest(&grant.journal.raw),
            "physical_dir":dir,"physical_journal":fid,"probe":key,"probe_etag":tag2});
        p.append_fact(PhaseV2::Qualified,fact)?;grant.verify()?;
    }
    Ok((Arc::new(grant),physical))
}

fn journal_rows(raw:&[u8])->Result<Vec<serde_json::Value>>{
    ensure!(!raw.is_empty()&&raw.len() as u64<=MAX_JOURNAL&&raw.last()==Some(&b'\n'),"qualification journal not a complete bounded chain");
    let mut rows=Vec::new();let mut offset=0;
    for line in raw.split_inclusive(|b|*b==b'\n'){
        ensure!(rows.len()<12&&line.len()>1&&line.len()<=8192,"qualification journal record extent");
        let v:serde_json::Value=serde_json::from_slice(&line[..line.len()-1])?;
        let phase=v.get("phase").and_then(serde_json::Value::as_str).context("journal phase")?;
        let fact=v.get("fact").context("journal fact")?;
        ensure!(v==serde_json::json!({"sequence":rows.len(),"previous":digest(&raw[..offset]),"phase":phase,"fact":fact})
            &&serde_json::to_vec(&v)?==line[..line.len()-1],"qualification journal sequence/canonical seal");
        offset+=line.len();rows.push(v);
    }
    ensure!(rows.len()==12&&offset==raw.len(),"qualification journal not completely observed");Ok(rows)
}
fn fact<'a>(rows:&'a[serde_json::Value],i:usize,phase:&str)->Result<&'a serde_json::Value>{
    let v=rows.get(i).context("qualification journal sequence")?;
    ensure!(v.get("phase").and_then(serde_json::Value::as_str)==Some(phase),"qualification journal phase mismatch");
    v.get("fact").context("qualification journal fact")
}
fn exact_fact(rows:&[serde_json::Value],i:usize,phase:&str,want:serde_json::Value)->Result<()>{
    ensure!(fact(rows,i,phase)?==&want,"qualification journal receipt mismatch");Ok(())
}
fn text_fact(v:&serde_json::Value,k:&str)->Result<String>{
    Ok(v.get(k).and_then(serde_json::Value::as_str).context("qualification journal string")?.to_owned())
}
fn strong_tag(s:&str)->bool{
    s.len()>2&&s.len()<=256&&s.starts_with('"')&&s.ends_with('"')&&s.as_bytes()[1..s.len()-1]
        .iter().all(|b|(0x21..=0x7e).contains(b)&&*b!=b'"'&&*b!=b','&&*b!=b'*')
}
fn committed_tag(rows:&[serde_json::Value],i:usize,step:&str,body:&[u8])->Result<String>{
    let result=fact(rows,i,"observed")?.get("result").context("qualification operation result")?;
    let status=result.get("status").and_then(serde_json::Value::as_u64).context("qualification PUT status")?;
    let tag=text_fact(result,"etag")?;
    ensure!(matches!(status,200|201)&&strong_tag(&tag),"unqualified durable PUT receipt");
    exact_fact(rows,i,"observed",serde_json::json!({"step":step,"result":{"status":status,"etag":tag,"digest":digest(body)}}))?;Ok(tag)
}
fn exact_arm(rows:&[serde_json::Value],i:usize,step:&str,key:&str,condition:&str,body:&[u8])->Result<()>{
    exact_fact(rows,i,"armed",serde_json::json!({"step":step,"key":key,"condition":condition,"bytes":body.len(),"digest":digest(body)}))
}
struct CompletedPrepublication{owner_etag:String,probe_key:String,probe_etag:String}
fn qualify_completed_journal(journal:&AttemptJournal,owner:&LocalDraftRequalification,config:&HeldFixtureConfig,catalog:&CatalogOwner,owner_bytes:&[u8],owner_incarnation:&str)->Result<CompletedPrepublication>{
    let scope=qualification_scope(owner,config,journal,catalog)?;
    qualify_completed_journal_at_scope(journal,owner,&scope,owner_bytes,owner_incarnation)
}
fn qualify_completed_journal_at_scope(journal:&AttemptJournal,owner:&LocalDraftRequalification,scope:&str,owner_bytes:&[u8],owner_incarnation:&str)->Result<CompletedPrepublication>{
    journal.verify()?;ensure!(journal.sealed,"qualification journal writable");
    let rows=journal_rows(&journal.raw)?;
    let nonce=text_fact(fact(&rows,0,"prepared")?,"nonce")?;
    ensure!(nonce.len()==32&&nonce.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&digest(nonce.as_bytes())==owner_incarnation,"qualification nonce mismatch");
    exact_fact(&rows,0,"prepared",serde_json::json!({"reviewed":owner.scope_digest,"scope":scope,"nonce":nonce}))?;
    exact_arm(&rows,1,"owner_create",OWNER_KEY,"If-None-Match:*",owner_bytes)?;
    let owner_etag=committed_tag(&rows,2,"owner_create",owner_bytes)?;
    let key=format!(".cloudsync-direct/processor-v1/probe/{nonce}/object");
    exact_arm(&rows,3,"probe_create",&key,"If-None-Match:*",BODY1)?;
    let tag1=committed_tag(&rows,4,"probe_create",BODY1)?;
    exact_arm(&rows,5,"probe_occupied_create",&key,"If-None-Match:*",RIVAL)?;
    exact_fact(&rows,6,"observed",serde_json::json!({"step":"probe_occupied_create","result":{"status":412,"unchanged_etag":tag1,"digest":digest(BODY1)}}))?;
    exact_arm(&rows,7,"probe_update",&key,&format!("If-Match:{tag1}"),BODY2)?;
    let tag2=committed_tag(&rows,8,"probe_update",BODY2)?;
    ensure!(tag1!=tag2,"qualification reused ETag");
    exact_arm(&rows,9,"probe_stale_update",&key,&format!("If-Match:{tag1}"),RIVAL)?;
    let result=fact(&rows,10,"observed")?.get("result").context("qualification stale operation result")?;
    let range=crate::remote_store::direct_s3_pack_split::VerifiedRangeWireReceipt{
        http_status:206,etag:tag2.clone(),range_header:"bytes=8-27".into(),
        content_range_header:format!("bytes 8-27/{}",BODY2.len()),bytes_len:20,blake3_digest:digest(&BODY2[8..28])
    };
    ensure!(result.get("status").and_then(serde_json::Value::as_u64)==Some(412),"qualification stale update status");
    exact_fact(&rows,10,"observed",serde_json::json!({"step":"probe_stale_update","result":{"status":412,"unchanged_etag":tag2,
        "digest":digest(BODY2),"range_receipt":range,"stale_range_status":412}}))?;
    exact_fact(&rows,11,"qualified",serde_json::json!({"owner":owner_etag,"probe":key,"validator":tag2,"no_replay":true,"probe_retained":true}))?;
    Ok(CompletedPrepublication{owner_etag,probe_key:key,probe_etag:tag2})
}

// Genuine prepublication reopen: no local or remote mutation, no new probe.
// Existing catalog session directories or extra remote objects are not
// adopted. The current provider owner and retained probe are read under their
// recorded strong validators. Data-bearing recovery is a separate contract.
#[doc(hidden)] pub fn open_existing_qualified_prepublication(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,reviewed:&str,explicit:bool)->Result<Arc<ActiveS3Grant>>{
    ensure!(explicit&&model::valid_hash(reviewed),"explicit reviewed draft qualification required");
    let owner=open_exclusive_draft(root,state,storage,reviewed)?;
    let config=HeldFixtureConfig::open(&owner)?;
    let(bucket,prefix)=literal_fixture_config(&config.config)?;
    let journal_dir=DirectoryFence::open(journal_state)?;let catalog_dir=DirectoryFence::open(catalog_state)?;
    for dir in [&journal_dir,&catalog_dir]{ensure!(separated(&dir.path,&owner.root.path)&&separated(&dir.path,&owner.state.path)
        &&separated(&dir.path,&config.path),"existing qualification state overlaps draft/config");}
    ensure!(separated(&journal_dir.path,&catalog_dir.path),"existing qualification/catalog overlap");
    let (catalog,owner_incarnation,remote_epoch)=CatalogOwner::inspect_prepublication(catalog_dir,&owner.scope_digest)?;
    let journal=AttemptJournal::inspect_sealed(journal_dir)?;
    let binding=Binding::new("direct-s3",&owner.draft.destination_digest,&owner.scope_digest).map_err(|_|anyhow::anyhow!("dedicated binding"))?;
    let scope=qualification_scope(&owner,&config,&journal,&catalog)?;
    let owner_bytes=owner_record(&owner,&binding,&scope,&owner_incarnation,&remote_epoch)?;
    let verified=qualify_completed_journal(&journal,&owner,&config,&catalog,&owner_bytes,&owner_incarnation)?;
    // Only after all local durable facts have qualified do we open the exact
    // literal fixture operator. No write/qualification adapter is called.
    let store=config.config.open_direct()?;
    let grant=ActiveS3Grant{owner,config,journal,catalog,store,binding,owner_bytes,owner_etag:verified.owner_etag,
        owner_incarnation,remote_epoch,bucket,prefix};
    grant.verify()?;
    complete_census(&grant.store,&[OWNER_KEY,verified.probe_key.as_str()])?;
    let(op,rt)=parts(&grant.store)?;
    let security=(&grant.store).remote_http_security().context("S3 connection policy unavailable")?;
    let got=s3_active_qualification_get_full_once(op,security,rt,&verified.probe_key,&verified.probe_etag,1024,Some(BODY2.len() as u64),Some(&digest(BODY2)))
        .map_err(|_|anyhow::anyhow!("current retained qualification probe not verified"))?;
    ensure!(got==BODY2,"retained qualification probe changed");
    grant.verify()?;
    Ok(Arc::new(grant))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    #[ignore="explicit owned loopback S3 fixture only; no external provider"]
    fn active_direct_s3_owned_loopback_qualification_grant_no_replay()->Result<()>{
        let endpoint=std::env::var("CLOUDSYNC_ACTIVE_S3_FIXTURE_ENDPOINT").context("owned fixture endpoint")?;
        let bucket=std::env::var("CLOUDSYNC_ACTIVE_S3_FIXTURE_BUCKET").context("owned fixture bucket")?;
        let tmp=tempfile::tempdir()?;let outer=tmp.path().canonicalize()?;
        let root=outer.join("root");let state=outer.join("state");let journal=outer.join("journal");let catalog=outer.join("catalog");let cfg=outer.join("storage.json");
        fs::create_dir(&root)?;for p in [&state,&journal,&catalog]{security::create_private(p)?;}
        let prefix=format!("/owned-active-{}/",model::new_id());
        fs::write(&cfg,serde_json::to_vec(&serde_json::json!({"backend":"s3","processor_family":"cloudsync","options":{"endpoint":endpoint,"bucket":bucket,"root":prefix,"region":"us-east-1","access_key_id":"fixture-access","secret_access_key":"fixture-secret"},"credentials":{}}))?)?;
        let draft=run(&root,&state,&cfg,true,false)?;
        let original=(fs::read(state.join(LEAF))?,fs::read(state.join(INTENT))?);
        assert!(qualify_owned_loopback_draft(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,false).is_err());
        let grant=qualify_owned_loopback_draft(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,true)?;
        grant.verify()?;assert_eq!(grant.root_path()?,root.canonicalize()?);
        assert_eq!(grant.catalog_state()?,catalog.canonicalize()?);
        assert_eq!(fs::read(state.join(LEAF))?,original.0);assert_eq!(fs::read(state.join(INTENT))?,original.1);
        let journal_bytes=fs::read(journal.join(JOURNAL))?;
        assert!(String::from_utf8_lossy(&journal_bytes).contains("\"phase\":\"qualified\""));
        assert!(crate::direct_s3_catalog_enrollment::run(&root,&state,&cfg,false,true).is_err(),"active lock not exclusive");
        let retained=grant.qualification_digest()?;
        drop(grant);
        let journal_path=journal.join(JOURNAL);
        let original_file=outer.join("retained-original-journal");
        fs::rename(&journal_path,&original_file)?;
        let mut substitute=security::create_direct_s3_qualification_journal(&journal_path)?;
        substitute.write_all(&journal_bytes)?;substitute.sync_all()?;drop(substitute);
        assert!(open_existing_qualified_prepublication(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,true).is_err(),"same bytes/new journal FID admitted");
        fs::rename(&journal_path,outer.join("retained-substitute-journal"))?;
        fs::rename(&original_file,&journal_path)?;
        // Same-name unqualified catalog bytes must be rejected without
        // inspecting or adopting them or issuing provider observations.
        let opaque_db=catalog.join("ordinary-processor-catalog-v1.sqlite");
        fs::write(&opaque_db,b"owned opaque prepublication negative")?;
        assert!(open_existing_qualified_prepublication(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,true).is_err());
        assert_eq!(fs::read(&opaque_db)?,b"owned opaque prepublication negative");
        fs::rename(&opaque_db,outer.join("retained-unqualified-catalog"))?;
        let grant=open_existing_qualified_prepublication(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,true)?;
        assert_eq!(grant.qualification_digest()?,retained);assert_eq!(fs::read(&journal_path)?,journal_bytes);
        let pack=crate::remote_store::direct_s3_pack_split::DirectS3DataPackSession::open_from_active(grant.clone(),"fixture-dir")?;
        assert!(pack.observe_remote_head_readonly()?.is_none());
        let split=crate::remote_store::direct_s3_pack_split::DirectS3SplitV4Session::open_from_active(grant.clone(),"fixture-large")?;
        assert!(split.observe_remote_split_head_readonly()?.is_none());
        drop(pack);drop(split);drop(grant);
        assert!(open_existing_qualified_prepublication(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,true).is_err(),"data-bearing/occupied session state adopted");
        assert!(qualify_owned_loopback_draft(&root,&state,&cfg,&journal,&catalog,&draft.scope_digest,true).is_err(),"qualified journal must not replay");
        assert_eq!(fs::read(journal.join(JOURNAL))?,journal_bytes);assert_eq!(digest(&journal_bytes),retained);
        assert_eq!(fs::read(state.join(LEAF))?,original.0);assert_eq!(fs::read(state.join(INTENT))?,original.1);
        Ok(())
    }
}
