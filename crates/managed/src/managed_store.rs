//! Explicit managed ordinary immutable store bridge. Not the visible Direct
//! tree, not a provider CAS claim, and never an implicit migration. Intended
//! only for a coordinator-controlled, non-public namespace.
use anyhow::{ensure,Context,Result};
use std::{fs,io::{self,Read,Write,Seek,SeekFrom},path::{Path,PathBuf}};
use cloudsync_base::{model,ordinary_file::{self,Identity,Stage,coordinated::ObjectStore},sync_coordinator::{FileVersion,ProviderVerifier,Request}};
use cloudsync_store::remote_store::Store;
const OWNER:&str=".cloudsync-managed-v1/owner.json";
fn object_path(id:&str)->Result<String>{
 ensure!(ordinary_file::valid_digest(id),"invalid allocated object ID");
 Ok(format!(".cloudsync-managed-v1/objects/{id}"))
}
struct PrivateDownload{file:tempfile::NamedTempFile}
impl Read for PrivateDownload{
 fn read(&mut self,buf:&mut [u8])->io::Result<usize>{self.file.as_file_mut().read(buf)}
}
pub(crate) struct StoreProvider{
 store:Store,scope:String,logical:String,path:String,marker:Vec<u8>,work:PathBuf,limit:u64,
}
impl StoreProvider{
 /// Must be called by the actual trusted authority with an explicitly
 /// selected exclusive namespace and private owned local staging directory.
 /// A weak provider is never granted native conditional mutation capability.
 pub(crate) fn open(store:Store,scope:&str,logical:&str,path:&str,authority_id:&str,work:&Path,limit:u64,initialize:bool)->Result<Self>{
   ensure!(!scope.is_empty()&&scope.len()<=128&&!logical.is_empty()&&logical.len()<=128&&model::valid_path(path)&&ordinary_file::valid_digest(authority_id)&&limit>0,"invalid managed scope");
   let md=fs::symlink_metadata(work)?;
   ensure!(md.is_dir()&&!md.file_type().is_symlink(),"invalid private work area");
   #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"reparse private work area")}
   let work=work.canonicalize()?;let marker=serde_json::to_vec(&serde_json::json!({"format":"cs-managed-ordinary-1","authority":authority_id,"scope":scope}))?;
   store.check_disjoint(&work,&work)?;
   let existing=store.stat(OWNER)?;
   if initialize{
      ensure!(existing.is_none()&&store.list("")?.is_empty(),"managed initialization requires explicitly empty destination");
      store.put_bytes(OWNER,&marker)?;
   }else{ensure!(existing.is_some(),"managed destination is not initialized");}
   let this=Self{store,scope:scope.into(),logical:logical.into(),path:path.into(),marker,work,limit};
   this.verify_owner()?;Ok(this)
 }
 fn verify_owner(&self)->Result<()>{
    let stat=self.store.stat(OWNER)?.context("managed owner missing")?;
    ensure!(stat.file&&stat.size==self.marker.len() as u64&&self.store.read(OWNER,0,stat.size)?==self.marker,"managed namespace belongs to different authority");
    Ok(())
 }
 fn read_exact_to(&self,id:&str,expected:&Identity,out:&mut impl Write)->Result<()>{
    self.verify_owner()?;
    ensure!(expected.size<=self.limit&&ordinary_file::valid_digest(&expected.digest),"managed file exceeds bound");
    let path=object_path(id)?;
    ensure!(self.store.copy_full_checked(&path,expected.size,out)?==*expected,"managed object digest changed");
    self.verify_owner()
 }
}
impl ProviderVerifier for StoreProvider{
 fn verify(&self,id:&str,digest:&str,size:u64)->Result<()>{
    let wanted=Identity{size,digest:digest.into()};self.read_exact_to(id,&wanted,&mut io::sink())
 }
}
impl ObjectStore for StoreProvider{
 fn permits(&self,scope:&str,logical:&str,path:&str)->bool{scope==self.scope&&logical==self.logical&&path==self.path}
 fn publish_candidate(&self,r:&Request,stage:&Stage)->Result<()>{
    ensure!(self.permits(&r.scope,&r.logical,&r.path)&&r.intent=="put"&&r.digest==stage.identity().digest&&r.size==Some(stage.identity().size)&&stage.identity().size<=self.limit,"unauthorized or inconsistent managed write");
    let id=r.object.as_ref().context("coordinator allocation missing")?;
    let path=object_path(id)?;self.verify_owner()?;
    if self.store.stat(&path)?.is_some(){return self.verify(id,&r.digest,r.size.unwrap())}
    let mut tmp=tempfile::NamedTempFile::new_in(&self.work)?;
    stage.read_verified(&mut tmp)?;tmp.flush()?;tmp.as_file().sync_all()?;
    self.verify_owner()?;
    // The trusted coordinator allocates a never-used opaque identifier. The
    // selected namespace must be exclusively controlled by cooperating
    // clients. An externally writable provider is not native CAS, and any
    // post-publication hash change is rejected by this/authority readback.
    // Never repair-overwrite pre-existing content, even on same request retry.
    if self.store.stat(&path)?.is_some(){return self.verify(id,&r.digest,r.size.unwrap())}
    let applied=self.store.publish(&path,tmp.path());
    if self.verify(id,&r.digest,r.size.unwrap()).is_ok(){return Ok(())}
    applied?;
    anyhow::bail!("managed candidate uncertain or corrupt; authority must not commit")
 }
 fn open_committed(&self,scope:&str,v:&FileVersion)->Result<Box<dyn Read>>{
    ensure!(scope==self.scope&&v.path==self.path,"managed read outside authorized scope");
    let expected=Identity{size:v.size,digest:v.digest.clone()};
    let mut file=tempfile::NamedTempFile::new_in(&self.work)?;
    self.read_exact_to(&v.object,&expected,&mut file)?;
    file.flush()?;file.as_file().sync_all()?;file.as_file_mut().seek(SeekFrom::Start(0))?;
    Ok(Box::new(PrivateDownload{file}))
 }
}
#[cfg(test)]mod tests{
 use cloudsync_store::remote_store::OpenStore;
 use super::*;
 use cloudsync_base::{ordinary_file::{StagingArea,coordinated},sync_coordinator::{Coordinator,ScopeAuthority}};
 struct Permit;
 impl ScopeAuthority for Permit{
   fn permits(&self,scope:&str,session:&str,logical:Option<&str>,path:Option<&str>,_intent:&str)->bool{
     scope=="test-scope"&&matches!(session,"device-a"|"device-b")&&logical.is_none_or(|l|l=="logical-a")&&path.is_none_or(|p|matches!(p,"docs/file"|"docs/moved"))
   }
 }
 fn contract(store:Store,root:&Path){
    let work=root.join("private-work");fs::create_dir(&work).unwrap();
    let source=root.join("source");let staged=StagingArea::create(&root.join("stages")).unwrap();
    let authority_id=model::digest(b"fixture trusted authority");let scope="test-scope";
    let provider=StoreProvider::open(store.clone(),scope,"logical-a","docs/file",&authority_id,&work,16*1024*1024,true).unwrap();
    let dbp=root.join("coordinator");Coordinator::initialize(&dbp).unwrap();
    let mut c=Coordinator::open(&dbp).unwrap();let lease=c.acquire(scope,"device-a",300,&Permit).unwrap();
    let v1=vec![7;2*1024*1024+13];fs::write(&source,&v1).unwrap();let s1=staged.snapshot(&source,16*1024*1024).unwrap();
    let a=coordinated::put(&mut c,&lease,"request-1","logical-a",0,"docs/file",&s1,&provider,&Permit).unwrap();assert_eq!(a.status,"committed");
    let (before,read)=coordinated::read_current(&c,scope,"device-a","logical-a",&staged,16*1024*1024,&provider,&Permit).unwrap();
    let mut data=Vec::new();read.read_verified(&mut data).unwrap();assert_eq!(data,v1);
    c.release(&lease,&Permit).unwrap();drop(c);
    let provider=StoreProvider::open(store.clone(),scope,"logical-a","docs/file",&authority_id,&work,16*1024*1024,false).unwrap();
    let mut c=Coordinator::open(&dbp).unwrap();let lease=c.acquire(scope,"device-b",300,&Permit).unwrap();
    let v2=vec![9;2*1024*1024+17];fs::write(&source,&v2).unwrap();let s2=staged.snapshot(&source,16*1024*1024).unwrap();
    let b=coordinated::put(&mut c,&lease,"request-2","logical-a",before.revision,"docs/file",&s2,&provider,&Permit).unwrap();assert_eq!(b.status,"committed");
    let (_,read)=coordinated::read_current(&c,scope,"device-b","logical-a",&staged,16*1024*1024,&provider,&Permit).unwrap();
    let mut data=Vec::new();read.read_verified(&mut data).unwrap();assert_eq!(data,v2);provider.verify(&before.object,&before.digest,before.size).unwrap();
    assert!(coordinated::read_current(&c,"wrong-scope","device-b","logical-a",&staged,16*1024*1024,&provider,&Permit).is_err());
    // A stale third update is retained as an immutable losing candidate.
    fs::write(&source,b"stale fixture version").unwrap();let stale_stage=staged.snapshot(&source,16*1024*1024).unwrap();
    let stale=coordinated::put(&mut c,&lease,"request-stale","logical-a",before.revision,"docs/file",&stale_stage,&provider,&Permit).unwrap();
    assert_eq!(stale.status,"conflict");let losing=stale.object.as_ref().unwrap();provider.verify(losing,&stale_stage.identity().digest,stale_stage.identity().size).unwrap();
    let current=c.current_version(scope,"device-b","logical-a",&Permit,&provider).unwrap();assert_eq!(current.object,b.object.clone().unwrap());
    // Move only the authoritative logical mapping; both immutable versions stay intact.
    let rename=c.prepare(&lease,"move-1","logical-a",current.revision,"move","",None,"docs/moved",&Permit).unwrap();
    assert_eq!(c.complete(&rename,&provider,&Permit).unwrap().status,"committed");
    let moved=StoreProvider::open(store.clone(),scope,"logical-a","docs/moved",&authority_id,&work,16*1024*1024,false).unwrap();
    let now=c.current_version(scope,"device-b","logical-a",&Permit,&moved).unwrap();assert_eq!(now.object,current.object);assert_eq!(now.path,"docs/moved");
    // External deletion of a self-created immutable object is detected before read;
    // fixture alone restores exact original bytes for subsequent tombstone check.
    let object=object_path(&now.object).unwrap();store.delete_file(&object).unwrap();
    assert!(coordinated::read_current(&c,scope,"device-b","logical-a",&staged,16*1024*1024,&moved,&Permit).is_err());
    store.put_bytes(&object,&v2).unwrap();moved.verify(&now.object,&now.digest,now.size).unwrap();
    let delete=c.prepare(&lease,"delete-1","logical-a",now.revision,"delete","",None,"docs/moved",&Permit).unwrap();
    assert_eq!(c.complete(&delete,&moved,&Permit).unwrap().status,"committed");c.release(&lease,&Permit).unwrap();drop(c);
    let restarted=Coordinator::open(&dbp).unwrap();assert!(coordinated::read_current(&restarted,scope,"device-a","logical-a",&staged,16*1024*1024,&moved,&Permit).is_err());
    moved.verify(&now.object,&now.digest,now.size).unwrap();moved.verify(&before.object,&before.digest,before.size).unwrap();moved.verify(losing,&stale_stage.identity().digest,stale_stage.identity().size).unwrap();
 }
 #[test]fn real_local_managed_store_provider(){let t=tempfile::tempdir().unwrap();let peer=t.path().join("peer");fs::create_dir(&peer).unwrap();contract(Store::Local(peer),t.path());}
 #[ignore = "needs a storage server: CLOUDSYNC_MANAGED_FIXTURE_CONFIG"]
 #[test]fn mature_loopback_managed_fixture(){
    let cfg=PathBuf::from(std::env::var_os("CLOUDSYNC_MANAGED_FIXTURE_CONFIG").expect("CLOUDSYNC_MANAGED_FIXTURE_CONFIG"));
    let config=cloudsync_store::remote_store::Config::read(&cfg).unwrap();
    assert!(matches!(config.backend.as_str(),"s3"|"webdav"|"sftp"|"ftp"|"ftps"));
    let endpoint=config.options.get("endpoint").unwrap();
    let url=if endpoint.contains("://"){reqwest::Url::parse(endpoint).unwrap()}else{reqwest::Url::parse(&format!("ftp://{endpoint}")).unwrap()};
    assert_eq!(url.host_str(),Some("127.0.0.1"));assert!(config.credentials.is_empty());
    let root=tempfile::tempdir().unwrap();contract(config.open().unwrap(),root.path());
    println!("MATURE_MANAGED_FIXTURE_OK {}",config.backend);
 }
 #[ignore = "needs a storage server: CLOUDSYNC_MANAGED_FIXTURE_CONFIG"]
 #[test]fn mature_ftp_delete_denied_fixture(){
    let cfg=PathBuf::from(std::env::var_os("CLOUDSYNC_MANAGED_FIXTURE_CONFIG").expect("CLOUDSYNC_MANAGED_FIXTURE_CONFIG"));
    let config=cloudsync_store::remote_store::Config::read(&cfg).unwrap();assert!(matches!(config.backend.as_str(),"ftp"|"ftps")&&config.credentials.is_empty());
    let endpoint=reqwest::Url::parse(config.options.get("endpoint").unwrap()).unwrap();assert_eq!(endpoint.host_str(),Some("127.0.0.1"));
    let store=config.open().unwrap();
    let p=".cloudsync-managed-v1/deny-delete";
    store.put_bytes(p,b"controlled fixture file").unwrap();
    assert!(store.delete_file(p).is_err(),"provider denial must not be successful deletion");
    assert_eq!(store.read_all(p).unwrap(),b"controlled fixture file");
    println!("MATURE_FTP_DENIAL_OK {}",config.backend);
 }
 #[ignore = "needs a storage server: CLOUDSYNC_MANAGED_FIXTURE_CONFIG"]
 #[test]fn mature_ftp_metadata_denial_fixture(){
    let cfg=PathBuf::from(std::env::var_os("CLOUDSYNC_MANAGED_FIXTURE_CONFIG").expect("CLOUDSYNC_MANAGED_FIXTURE_CONFIG"));
    let config=cloudsync_store::remote_store::Config::read(&cfg).unwrap();assert!(matches!(config.backend.as_str(),"ftp"|"ftps")&&config.credentials.is_empty());
    let endpoint=reqwest::Url::parse(config.options.get("endpoint").unwrap()).unwrap();assert_eq!(endpoint.host_str(),Some("127.0.0.1"));
    let store=config.open().unwrap();
    assert!(store.stat("blocked/known").is_err());assert!(store.list("blocked").is_err());assert!(store.delete_dir("blocked").is_err());
    println!("MATURE_FTP_METADATA_DENIAL_OK");
 }
}
