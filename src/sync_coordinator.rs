//! Cooperative sync coordinator for providers without native conflict/lock primitives.
//! This is a local transaction service contract, not a wired network service.
//! Authority comes from the configured control service; no provider overwrite is a lock.
use anyhow::{bail,ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction,TransactionBehavior};
use std::{fs,path::Path,time::{Duration,SystemTime,UNIX_EPOCH}};
#[cfg(test)] use std::{path::PathBuf,process::{Command,Stdio}};
use uuid::Uuid;
fn hash(b:&[u8])->String{blake3::hash(b).to_hex().to_string()}
fn opaque(s:&str)->bool{s.len()==64&&s.bytes().all(|v|v.is_ascii_hexdigit())}
fn token_id(s:&str)->bool{!s.is_empty()&&s.len()<=128&&s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'))}
#[derive(Clone,Debug,PartialEq,Eq)]pub struct Lease{pub scope:String,pub owner:String,pub token:i64,pub expires:i64}
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]#[serde(deny_unknown_fields)]pub struct Request{pub request:String,pub scope:String,pub owner:String,pub token:i64,pub logical:String,pub expected:i64,pub intent:String,pub digest:String,pub size:Option<u64>,pub path:String,pub object:Option<String>}
#[derive(Clone,Debug,PartialEq,Eq)]pub struct RecoveredReceipt{pub outcome:Outcome,pub candidate_verified:bool}
#[derive(Clone,Debug,PartialEq,Eq)]pub struct Outcome{pub status:String,pub revision:i64,pub object:Option<String>,pub size:Option<u64>,pub reason:String}
#[derive(Clone,Debug,PartialEq,Eq)]pub struct FileVersion{pub revision:i64,pub object:String,pub digest:String,pub size:u64,pub path:String}
/// Trusted service authorizer. A missing integration grants no permissions.
pub trait ScopeAuthority{fn permits(&self,_scope:&str,_session:&str,_logical:Option<&str>,_path:Option<&str>,_intent:&str)->bool{false}}
/// Verification is called outside SQLite write transactions.
pub trait ProviderVerifier{fn verify(&self,immutable_id:&str,expected_digest:&str,expected_size:u64)->Result<()>;}
#[cfg(test)]
struct WeakProvider{root:PathBuf}
#[cfg(test)]
impl WeakProvider{
 fn new(root:PathBuf)->Result<Self>{ensure!(root.is_dir(),"missing synthetic provider");Ok(Self{root})}
 // Deliberately ordinary write, not a synchronization primitive. The coordinator
 // allocates a never-reused object identity. Clients cannot pick a shared path.
 fn put_candidate(&self,r:&Request,bytes:&[u8])->Result<()>{
  let id=r.object.as_ref().context("no allocated candidate")?;ensure!(opaque(id)&&hash(bytes)==r.digest&&r.size==Some(bytes.len() as u64),"allocated object, size or digest mismatch");
  let path=self.root.join(id);if path.exists(){ensure!(self.read_verified(id,&r.digest,r.size.context("missing candidate size")?)?==bytes,"candidate differs; no repair overwrite");return Ok(())}
  // A weak provider cannot atomically protect even this existence check from external writes.
  // Cooperative clients only receive this single allocation for these exact bytes.
  fs::write(path,bytes)?;Ok(())
 }
 fn read_verified(&self,id:&str,digest:&str,size:u64)->Result<Vec<u8>>{ensure!(opaque(id)&&opaque(digest)&&size<=8*1024*1024,"invalid object identity or size");let p=self.root.join(id);ensure!(fs::metadata(&p)?.len()==size,"external/provider size conflict");let b=fs::read(p)?;ensure!(b.len() as u64==size&&hash(&b)==digest,"external/provider object modification conflict");Ok(b)}
}
#[cfg(test)]
impl ProviderVerifier for WeakProvider{fn verify(&self,id:&str,digest:&str,size:u64)->Result<()>{self.read_verified(id,digest,size).map(|_|())}}
#[cfg(test)]
struct TestAuthority;
#[cfg(test)]
impl ScopeAuthority for TestAuthority{fn permits(&self,scope:&str,session:&str,_logical:Option<&str>,_path:Option<&str>,_intent:&str)->bool{!session.is_empty()&&matches!(scope,"authorized-scope"|"race-scope")}}
#[derive(Clone,Debug,PartialEq,Eq)]struct Current{revision:i64,deleted:bool,object:Option<String>,digest:String,size:u64,path:String}
pub struct Coordinator{db:Connection,fixture_clock:bool}
impl Coordinator{
 pub fn initialize(path:&Path)->Result<()>{
  let parent=path.parent().context("coordinator state parent")?;let md=fs::symlink_metadata(parent)?;ensure!(md.is_dir()&&!md.file_type().is_symlink(),"untrusted coordinator state parent");
  #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"coordinator parent is reparse point");}
  fs::OpenOptions::new().create_new(true).write(true).open(path)?;
  let db=Connection::open(path)?;db.busy_timeout(Duration::from_secs(10))?;
  db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA user_version=3;
  CREATE TABLE time(now INTEGER NOT NULL); INSERT INTO time VALUES(100);
  CREATE TABLE lease(scope TEXT PRIMARY KEY,owner TEXT NOT NULL,token INTEGER NOT NULL,expires INTEGER NOT NULL);
  CREATE TABLE file(scope TEXT NOT NULL,id TEXT NOT NULL,revision INTEGER NOT NULL,deleted INTEGER NOT NULL,object TEXT,digest TEXT NOT NULL,size INTEGER NOT NULL CHECK(size>=0),path TEXT NOT NULL,path_key TEXT NOT NULL,PRIMARY KEY(scope,id));
  CREATE UNIQUE INDEX live_path ON file(scope,path_key) WHERE deleted=0;
  CREATE TABLE catalog_generation(scope TEXT PRIMARY KEY,generation INTEGER NOT NULL CHECK(generation>0));
  CREATE INDEX catalog_keyset ON file(scope,path_key,id);
  CREATE TABLE request(request TEXT PRIMARY KEY,scope TEXT NOT NULL,owner TEXT NOT NULL,token INTEGER NOT NULL,logical TEXT NOT NULL,expected INTEGER NOT NULL,intent TEXT NOT NULL,digest TEXT NOT NULL,size INTEGER CHECK(size>=0),path TEXT NOT NULL,object TEXT UNIQUE);
  CREATE TABLE receipt(request TEXT PRIMARY KEY,status TEXT NOT NULL,revision INTEGER NOT NULL,object TEXT,size INTEGER CHECK(size>=0),reason TEXT NOT NULL);
  CREATE TABLE history(scope TEXT,id TEXT,revision INTEGER,deleted INTEGER,object TEXT,digest TEXT,size INTEGER NOT NULL CHECK(size>=0),path TEXT,PRIMARY KEY(scope,id,revision));")?;Ok(())
 }
 pub fn open(path:&Path)->Result<Self>{let md=fs::symlink_metadata(path)?;ensure!(md.is_file()&&!md.file_type().is_symlink(),"invalid coordinator state file");
  #[cfg(windows)] {use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"coordinator state is reparse point");}
  let db=Connection::open(path)?;db.busy_timeout(Duration::from_secs(10))?;let version:i64=db.query_row("PRAGMA user_version",[],|r|r.get(0))?;ensure!(matches!(version,2|3),"unsupported coordinator schema: verified size migration required; no guessing");Ok(Self{db,fixture_clock:false})}
 /// Explicit local maintenance only. Never called by open or network routing.
 pub fn migrate_catalog_generation(&mut self)->Result<()>{
   let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
   let schema:i64=tx.query_row("PRAGMA user_version",[],|r|r.get(0))?;
   ensure!(schema==2,"catalog migration requires exact v2 schema");
   tx.execute_batch("CREATE TABLE catalog_generation(scope TEXT PRIMARY KEY,generation INTEGER NOT NULL CHECK(generation>0)); CREATE INDEX catalog_keyset ON file(scope,path_key,id); INSERT INTO catalog_generation SELECT DISTINCT scope,1 FROM file; PRAGMA user_version=3;")?;
   tx.commit()?;Ok(())
 }
 #[cfg(test)] fn open_fixture(path:&Path)->Result<Self>{let mut c=Self::open(path)?;c.fixture_clock=true;Ok(c)}
 // Authoritative coordinator time, not client-supplied. Synthetic test advances
 // it explicitly; production service must own its clock.
 fn now(tx:&Transaction,fixture:bool)->Result<i64>{let saved:i64=tx.query_row("SELECT now FROM time",[],|r|r.get(0))?;if fixture{return Ok(saved)}let observed=i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;let now=saved.max(observed);if now>saved{tx.execute("UPDATE time SET now=?1",[now])?;}Ok(now)}
 #[cfg(test)] fn advance_for_test(&self,delta:i64)->Result<()>{ensure!(delta>0,"non-monotonic clock");self.db.execute("UPDATE time SET now=now+?1",[delta])?;Ok(())}
 pub fn acquire(&mut self,scope:&str,owner:&str,ttl:i64,authority:&impl ScopeAuthority)->Result<Lease>{
  ensure!(authority.permits(scope,owner,None,None,"lease"),"unauthorized lease scope or session");
  ensure!(token_id(scope)&&token_id(owner)&&(1..=1000).contains(&ttl),"invalid lease");
  let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;let now=Self::now(&tx,self.fixture_clock)?;
  let prior:Option<(String,i64,i64)>=tx.query_row("SELECT owner,token,expires FROM lease WHERE scope=?1",[scope],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
  let token=match prior{Some((o,t,e))if e>now=>{ensure!(o==owner,"lease held by another writer");t},Some((_,t,_))=>t.checked_add(1).context("fencing exhaustion")?,None=>1};
  let expires=now.checked_add(ttl).context("lease expiry overflow")?;
  tx.execute("INSERT INTO lease VALUES(?1,?2,?3,?4) ON CONFLICT(scope) DO UPDATE SET owner=excluded.owner,token=excluded.token,expires=excluded.expires",params![scope,owner,token,expires])?;tx.commit()?;
  Ok(Lease{scope:scope.into(),owner:owner.into(),token,expires})
 }
 fn lease_valid(tx:&Transaction,l:&Lease,fixture:bool)->Result<bool>{let now=Self::now(tx,fixture)?;let x:Option<(String,i64,i64)>=tx.query_row("SELECT owner,token,expires FROM lease WHERE scope=?1",[&l.scope],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;Ok(x.is_some_and(|(o,t,e)|o==l.owner&&t==l.token&&e>now))}
 pub fn release(&mut self,l:&Lease,authority:&impl ScopeAuthority)->Result<bool>{ensure!(authority.permits(&l.scope,&l.owner,None,None,"release"),"unauthorized lease release");let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;let n=tx.execute("UPDATE lease SET expires=0 WHERE scope=?1 AND owner=?2 AND token=?3",params![l.scope,l.owner,l.token])?;tx.commit()?;Ok(n==1)}
 fn request(tx:&Transaction,id:&str)->Result<Option<Request>>{Ok(tx.query_row("SELECT request,scope,owner,token,logical,expected,intent,digest,size,path,object FROM request WHERE request=?1",[id],|r|Ok(Request{request:r.get(0)?,scope:r.get(1)?,owner:r.get(2)?,token:r.get(3)?,logical:r.get(4)?,expected:r.get(5)?,intent:r.get(6)?,digest:r.get(7)?,size:r.get(8)?,path:r.get(9)?,object:r.get(10)?})).optional()?)}
 pub fn prepare(&mut self,l:&Lease,request:&str,logical:&str,expected:i64,intent:&str,digest:&str,size:Option<u64>,path:&str,authority:&impl ScopeAuthority)->Result<Request>{
  ensure!(authority.permits(&l.scope,&l.owner,Some(logical),Some(path),intent),"unauthorized mutation");
  ensure!(token_id(request)&&token_id(logical)&&expected>=0&&matches!(intent,"put"|"delete"|"move")&&wps365_sdk::model::valid_path(path),"invalid request");
  ensure!(if intent=="put"{opaque(digest)&&size.is_some_and(|n|n<=i64::MAX as u64)}else{digest.is_empty()&&size.is_none()},"invalid content digest/size");
  let observed_path:Option<String>=self.db.query_row("SELECT path FROM file WHERE scope=?1 AND id=?2",params![l.scope,logical],|r|r.get(0)).optional()?;
  if let Some(p)=&observed_path{ensure!(authority.permits(&l.scope,&l.owner,Some(logical),Some(p),"source"),"unauthorized source path before allocation");}
  let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let current_path:Option<String>=tx.query_row("SELECT path FROM file WHERE scope=?1 AND id=?2",params![l.scope,logical],|r|r.get(0)).optional()?;
  ensure!(current_path==observed_path,"source path changed; refresh before allocating");
  if let Some(r)=Self::request(&tx,request)?{
   ensure!(r.scope==l.scope&&r.owner==l.owner&&r.token==l.token&&r.logical==logical&&r.expected==expected&&r.intent==intent&&r.digest==digest&&r.size==size&&r.path==path,"idempotency key reused for different intent");tx.commit()?;return Ok(r)
  }
  ensure!(Self::lease_valid(&tx,l,self.fixture_clock)?,"stale lease/fence");
  let object=if intent=="put"{Some(hash(Uuid::new_v4().as_bytes()))}else{None};
  let r=Request{request:request.into(),scope:l.scope.clone(),owner:l.owner.clone(),token:l.token,logical:logical.into(),expected,intent:intent.into(),digest:digest.into(),size,path:path.into(),object};
  tx.execute("INSERT INTO request VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",params![r.request,r.scope,r.owner,r.token,r.logical,r.expected,r.intent,r.digest,r.size,r.path,r.object])?;tx.commit()?;Ok(r)
 }
 fn receipt(tx:&Transaction,id:&str)->Result<Option<Outcome>>{Ok(tx.query_row("SELECT status,revision,object,size,reason FROM receipt WHERE request=?1",[id],|r|Ok(Outcome{status:r.get(0)?,revision:r.get(1)?,object:r.get(2)?,size:r.get(3)?,reason:r.get(4)?})).optional()?)}
 fn finish_receipt(tx:&Transaction,id:&str,o:&Outcome)->Result<()>{tx.execute("INSERT INTO receipt VALUES(?1,?2,?3,?4,?5,?6)",params![id,o.status,o.revision,o.object,o.size,o.reason])?;Ok(())}
 fn current(tx:&Transaction,scope:&str,logical:&str)->Result<Option<Current>>{
  Ok(tx.query_row("SELECT revision,deleted,object,digest,size,path FROM file WHERE scope=?1 AND id=?2",params![scope,logical],|r|Ok(Current{revision:r.get(0)?,deleted:r.get(1)?,object:r.get(2)?,digest:r.get(3)?,size:r.get(4)?,path:r.get(5)?})).optional()?)
 }
 /// Provider verification occurs outside the SQLite transaction. The final CAS
 /// rechecks authority, fencing and the authoritative version snapshot.
 pub fn complete(&mut self,r:&Request,provider:&impl ProviderVerifier,authority:&impl ScopeAuthority)->Result<Outcome>{
  ensure!(authority.permits(&r.scope,&r.owner,Some(&r.logical),Some(&r.path),&r.intent),"unauthorized mutation");
  let lease=Lease{scope:r.scope.clone(),owner:r.owner.clone(),token:r.token,expires:0};
  if r.expected>0{let source:Option<String>=self.db.query_row("SELECT path FROM history WHERE scope=?1 AND id=?2 AND revision=?3",params![r.scope,r.logical,r.expected],|x|x.get(0)).optional()?;
   let path=source.context("prior source version unavailable; rebase before retry")?;ensure!(authority.permits(&r.scope,&r.owner,Some(&r.logical),Some(&path),"source"),"unauthorized prior source path");
  }
  let (observed,initially_valid)={
   let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
   ensure!(Self::request(&tx,&r.request)?.as_ref()==Some(r),"unallocated/mutated request");
   // An idempotent retry may return a prior receipt but never creates another revision.
   if let Some(o)=Self::receipt(&tx,&r.request)?{tx.commit()?;return Ok(o)}
   let current=Self::current(&tx,&r.scope,&r.logical)?;
   let valid=Self::lease_valid(&tx,&lease,self.fixture_clock)?;
   tx.commit()?;(current,valid)
  };
  if let Some(c)=&observed{ensure!(authority.permits(&r.scope,&r.owner,Some(&r.logical),Some(&c.path),"source"),"unauthorized source path");}
  let initially_valid=initially_valid&&observed.as_ref().map_or(0,|c|c.revision)==r.expected&&observed.as_ref().is_none_or(|c|!c.deleted);
  let existing_ok=if initially_valid{observed.as_ref().is_none_or(|c|c.deleted||c.object.as_ref().is_some_and(|id|provider.verify(id,&c.digest,c.size).is_ok()))}else{false};
  let candidate_ok=if initially_valid&&r.intent=="put"{r.object.as_ref().is_some_and(|id|r.size.is_some_and(|size|provider.verify(id,&r.digest,size).is_ok()))}else{r.intent!="put"};
  ensure!(authority.permits(&r.scope,&r.owner,Some(&r.logical),Some(&r.path),&r.intent),"authority revoked during verification");
  if let Some(c)=&observed{ensure!(authority.permits(&r.scope,&r.owner,Some(&r.logical),Some(&c.path),"source"),"source authority revoked during verification");}
  let tx=self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
  ensure!(Self::request(&tx,&r.request)?.as_ref()==Some(r),"unallocated/mutated request");
  if let Some(o)=Self::receipt(&tx,&r.request)?{tx.commit()?;return Ok(o)}
  let current=Self::current(&tx,&r.scope,&r.logical)?;
  let rev=current.as_ref().map_or(0,|c|c.revision);
  let path_key=r.path.to_lowercase();ensure!(wps365_sdk::model::valid_path(&path_key),"invalid canonical path");
  let conflict=if !Self::lease_valid(&tx,&lease,self.fixture_clock)?{Some("stale fencing token")}
   else if current!=observed||rev!=r.expected{Some("version conflict")}
   else if current.as_ref().is_some_and(|c|c.deleted){Some("tombstoned identity")}
   else if current.is_none()&&r.intent!="put"{Some("missing logical file")}
   else if !existing_ok{Some("external/provider modification")}
   else if !candidate_ok{Some("candidate missing or corrupt")}
   else if r.intent!="delete"&&!managed_typed_directory::typed_file_destination(&tx,&r.scope,&r.path)?{Some("typed directory destination conflict")}
   else if r.intent!="delete"&&tx.query_row("SELECT EXISTS(SELECT 1 FROM file WHERE scope=?1 AND path_key=?2 AND id<>?3 AND deleted=0)",params![r.scope,path_key,r.logical],|x|x.get::<_,bool>(0))?{Some("path conflict")}else{None};
  if let Some(reason)=conflict{let o=Outcome{status:"conflict".into(),revision:rev,object:r.object.clone(),size:r.size,reason:reason.into()};Self::finish_receipt(&tx,&r.request,&o)?;tx.commit()?;return Ok(o)}
  let revision=rev.checked_add(1).context("logical revision overflow")?;
  let (deleted,object,digest,size,path)=match r.intent.as_str(){
   "put"=>(false,r.object.clone(),r.digest.clone(),r.size.context("missing allocated size")?,r.path.clone()),
   "delete"=>{let c=current.unwrap();(true,c.object,c.digest,c.size,c.path)},
   "move"=>{let c=current.unwrap();(false,c.object,c.digest,c.size,r.path.clone())},
   _=>bail!("unknown intent"),
  };
  let final_key=path.to_lowercase();
  tx.execute("INSERT INTO file VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT(scope,id) DO UPDATE SET revision=excluded.revision,deleted=excluded.deleted,object=excluded.object,digest=excluded.digest,size=excluded.size,path=excluded.path,path_key=excluded.path_key",params![r.scope,r.logical,revision,deleted,object,digest,size,path,final_key])?;
  tx.execute("INSERT INTO history VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![r.scope,r.logical,revision,deleted,object,digest,size,path])?;
  let schema:i64=tx.query_row("PRAGMA user_version",[],|r|r.get(0))?;
  if schema==3{
    let prior:Option<i64>=tx.query_row("SELECT generation FROM catalog_generation WHERE scope=?1",[&r.scope],|v|v.get(0)).optional()?;
    let next=prior.unwrap_or(0).checked_add(1).context("catalog generation exhausted")?;
    tx.execute("INSERT INTO catalog_generation VALUES(?1,?2) ON CONFLICT(scope) DO UPDATE SET generation=excluded.generation",params![r.scope,next])?;
  }
  let o=Outcome{status:"committed".into(),revision,object,size:Some(size),reason:String::new()};Self::finish_receipt(&tx,&r.request,&o)?;tx.commit()?;Ok(o)
 }
 /// Read-only recovery after a lost response or process restart. The caller
 /// supplies the exact persisted allocated request and its authenticated scope
 /// and session (never a newly generated object or lease token).
 pub fn recover_receipt(&self,scope:&str,session:&str,r:&Request,provider:&impl ProviderVerifier,authority:&impl ScopeAuthority)->Result<Option<RecoveredReceipt>>{
   ensure!(scope==r.scope&&session==r.owner&&authority.permits(scope,session,Some(&r.logical),Some(&r.path),&r.intent),"unauthorized receipt recovery");
   let prior_source=if r.expected>0{let source:Option<String>=self.db.query_row("SELECT path FROM history WHERE scope=?1 AND id=?2 AND revision=?3",params![scope,r.logical,r.expected],|v|v.get(0)).optional()?;ensure!(source.as_ref().is_some_and(|p|authority.permits(scope,session,Some(&r.logical),Some(p),"source")),"unauthorized prior source revision");source}else{None};
   let (outcome,history)={let tx=self.db.unchecked_transaction()?;ensure!(Self::request(&tx,&r.request)?.as_ref()==Some(r),"unallocated or changed persisted request");let Some(o)=Self::receipt(&tx,&r.request)?else{tx.commit()?;ensure!(authority.permits(scope,session,Some(&r.logical),Some(&r.path),&r.intent)&&prior_source.as_ref().is_none_or(|p|authority.permits(scope,session,Some(&r.logical),Some(p),"source")),"receipt authority revoked");return Ok(None)};
     let hist:Option<(bool,Option<String>,String,u64,String)>=if o.status=="committed"{Some(tx.query_row("SELECT deleted,object,digest,size,path FROM history WHERE scope=?1 AND id=?2 AND revision=?3",params![scope,r.logical,o.revision],|v|Ok((v.get(0)?,v.get(1)?,v.get(2)?,v.get(3)?,v.get(4)?)))?)}else{None};tx.commit()?;(o,hist)};
   let verified=if let Some((deleted,object,digest,size,path))=&history{
      ensure!(authority.permits(scope,session,Some(&r.logical),Some(path),"read")&&*deleted==(r.intent=="delete")&&object==&outcome.object&&Some(*size)==outcome.size&&opaque(digest),"receipt history identity mismatch");
      if r.intent=="put"{ensure!(r.object==*object&&r.digest==*digest&&r.size==Some(*size)&&r.path==*path,"receipt does not describe allocated upload");}
      if r.intent=="move"{ensure!(r.path==*path,"receipt move path mismatch");}
      provider.verify(object.as_deref().context("committed historical object unavailable")?,digest,*size)?;true
   }else{ensure!(outcome.status=="conflict"&&outcome.object==r.object&&outcome.size==r.size,"unknown or inconsistent conflict receipt");if r.intent=="put"{r.object.as_ref().zip(r.size).is_some_and(|(id,size)|provider.verify(id,&r.digest,size).is_ok())}else{false}};
   ensure!(authority.permits(scope,session,Some(&r.logical),Some(&r.path),&r.intent)&&prior_source.as_ref().is_none_or(|p|authority.permits(scope,session,Some(&r.logical),Some(p),"source")),"receipt authority revoked");
   if let Some((_,_,_,_,path))=&history{ensure!(authority.permits(scope,session,Some(&r.logical),Some(path),"read"),"history authority revoked");}
   let tx=self.db.unchecked_transaction()?;ensure!(Self::request(&tx,&r.request)?.as_ref()==Some(r)&&Self::receipt(&tx,&r.request)?.as_ref()==Some(&outcome),"receipt changed during verification");
   if let Some(prior)=&history{let after:(bool,Option<String>,String,u64,String)=tx.query_row("SELECT deleted,object,digest,size,path FROM history WHERE scope=?1 AND id=?2 AND revision=?3",params![scope,r.logical,outcome.revision],|v|Ok((v.get(0)?,v.get(1)?,v.get(2)?,v.get(3)?,v.get(4)?)))?;ensure!(&after==prior,"receipt history changed during verification");}
   tx.commit()?;Ok(Some(RecoveredReceipt{outcome,candidate_verified:verified}))
 }
 /// Returns an integrity-checked authoritative version, not raw untrusted provider bytes.
 pub fn current_version(&self,scope:&str,session:&str,logical:&str,authority:&impl ScopeAuthority,provider:&impl ProviderVerifier)->Result<FileVersion>{
  ensure!(authority.permits(scope,session,Some(logical),None,"read"),"unauthorized scope");
  let read=||->Result<Current>{Ok(self.db.query_row("SELECT revision,deleted,object,digest,size,path FROM file WHERE scope=?1 AND id=?2",params![scope,logical],|r|Ok(Current{revision:r.get(0)?,deleted:r.get(1)?,object:r.get(2)?,digest:r.get(3)?,size:r.get(4)?,path:r.get(5)?}))?)};
  let before=read()?;ensure!(!before.deleted&&authority.permits(scope,session,Some(logical),Some(&before.path),"read"),"not readable");
  let object=before.object.clone().context("no authoritative object")?;provider.verify(&object,&before.digest,before.size)?;
  ensure!(read()?==before&&authority.permits(scope,session,Some(logical),Some(&before.path),"read"),"version or authorization changed");
  Ok(FileVersion{revision:before.revision,object,digest:before.digest,size:before.size,path:before.path})
 }
 #[cfg(test)]
 fn read_current(&self,scope:&str,id:&str,provider:&WeakProvider)->Result<Vec<u8>>{
  let (deleted,object,digest,size):(bool,Option<String>,String,u64)=self.db.query_row("SELECT deleted,object,digest,size FROM file WHERE scope=?1 AND id=?2",params![scope,id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
  ensure!(!deleted,"logical tombstone");provider.read_verified(&object.context("no object")?,&digest,size)
 }
 #[cfg(test)]
 fn read_history(&self,scope:&str,id:&str,revision:i64,provider:&WeakProvider)->Result<Vec<u8>>{
  let (deleted,object,digest,size):(bool,Option<String>,String,u64)=self.db.query_row("SELECT deleted,object,digest,size FROM history WHERE scope=?1 AND id=?2 AND revision=?3",params![scope,id,revision],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
  ensure!(!deleted,"historical tombstone");provider.read_verified(&object.context("no object")?,&digest,size)
 }
}
#[cfg(test)]
fn fixture(label:&str)->(PathBuf,PathBuf,WeakProvider){let root=std::env::temp_dir().join(format!("dot-cs-coordinator-{}-{label}",std::process::id()));assert!(!root.exists());fs::create_dir(&root).unwrap();let provider=root.join("weak");fs::create_dir(&provider).unwrap();let db=root.join("coordinator.sqlite");Coordinator::initialize(&db).unwrap();(root,db,WeakProvider::new(provider).unwrap())}
#[test]fn actual_persisted_receipt_recovery_verifies_history_without_mutation(){
 let(root,db,p)=fixture("receipt-recover");let auth=TestAuthority;let mut c=Coordinator::open_fixture(&db).unwrap();let lease=c.acquire("authorized-scope","device-A",20,&auth).unwrap();let data=b"actual submitted bytes";let r=c.prepare(&lease,"request","doc",0,"put",&hash(data),Some(data.len() as u64),"doc",&auth).unwrap();p.put_candidate(&r,data).unwrap();assert!(c.recover_receipt("authorized-scope","device-A",&r,&p,&auth).unwrap().is_none());let out=c.complete(&r,&p,&auth).unwrap();assert_eq!(out.status,"committed");
 let pending=root.join("owned-outbox.json");fs::write(&pending,serde_json::to_vec(&r).unwrap()).unwrap();drop(c);let mut c=Coordinator::open_fixture(&db).unwrap();c.advance_for_test(21).unwrap();let other=c.acquire("authorized-scope","device-B",20,&auth).unwrap();assert!(other.token>lease.token);let saved:Request=serde_json::from_slice(&fs::read(pending).unwrap()).unwrap();let recovered=c.recover_receipt("authorized-scope","device-A",&saved,&p,&auth).unwrap().unwrap();assert_eq!(recovered.outcome,out);assert!(recovered.candidate_verified);assert!(c.recover_receipt("authorized-scope","device-B",&saved,&p,&auth).is_err());
 let current=c.current_version("authorized-scope","device-B","doc",&auth,&p).unwrap();assert_eq!(current.revision,out.revision);let path=p.root.join(current.object);fs::write(&path,b"synthetic external change").unwrap();assert!(c.recover_receipt("authorized-scope","device-A",&saved,&p,&auth).is_err());assert_eq!(fs::read(path).unwrap(),b"synthetic external change");assert_eq!(c.db.query_row("SELECT COUNT(*) FROM history",[],|r|r.get::<_,i64>(0)).unwrap(),1);
}
#[test]fn fenced_stale_upload_conflict_idempotency_history_and_external_change(){
 let(root,db,p)=fixture("fencing");let mut a=Coordinator::open_fixture(&db).unwrap();let stale=a.acquire("authorized-scope","device-A",10,&TestAuthority).unwrap();let ar=a.prepare(&stale,"request-A","logical",0,"put",&hash(b"offline candidate"),Some(b"offline candidate".len() as u64),"doc.txt",&TestAuthority).unwrap();p.put_candidate(&ar,b"offline candidate").unwrap();
 assert!(Coordinator::open_fixture(&db).unwrap().acquire("authorized-scope","device-B",10,&TestAuthority).is_err());
 a.advance_for_test(11).unwrap();let mut b=Coordinator::open_fixture(&db).unwrap();let live=b.acquire("authorized-scope","device-B",20,&TestAuthority).unwrap();assert!(live.token>stale.token);
 let br=b.prepare(&live,"request-B","logical",0,"put",&hash(b"winner"),Some(b"winner".len() as u64),"doc.txt",&TestAuthority).unwrap();p.put_candidate(&br,b"winner").unwrap();let committed=b.complete(&br,&p,&TestAuthority).unwrap();assert_eq!(committed.status,"committed");assert_eq!(committed.revision,1);
 let loser=a.complete(&ar,&p,&TestAuthority).unwrap();assert_eq!(loser.status,"conflict");assert_eq!(loser.reason,"stale fencing token");assert_eq!(p.read_verified(ar.object.as_ref().unwrap(),&ar.digest,ar.size.unwrap()).unwrap(),b"offline candidate");
 assert!(!a.release(&stale,&TestAuthority).unwrap());assert_eq!(b.read_current("authorized-scope","logical",&p).unwrap(),b"winner");
 // Lost reply, reconnect with same request: no new version even after expiry.
 b.advance_for_test(21).unwrap();let mut reconnect=Coordinator::open_fixture(&db).unwrap();assert_eq!(reconnect.complete(&br,&p,&TestAuthority).unwrap(),committed);
 let mut altered=br.clone();altered.digest=hash(b"other");assert!(reconnect.complete(&altered,&p,&TestAuthority).is_err());let mut size_changed=br.clone();size_changed.size=Some(999);assert!(reconnect.complete(&size_changed,&p,&TestAuthority).is_err());
 let next=reconnect.acquire("authorized-scope","device-B",20,&TestAuthority).unwrap();assert!(next.token>live.token);
 let moved=reconnect.prepare(&next,"request-move","logical",1,"move","",None,"renamed.txt",&TestAuthority).unwrap();let m=reconnect.complete(&moved,&p,&TestAuthority).unwrap();assert_eq!(m.revision,2);assert_eq!(m.object,committed.object);assert_eq!(m.size,committed.size);
 let collision=reconnect.prepare(&next,"request-case","different-id",0,"put",&hash(b"case candidate"),Some(b"case candidate".len() as u64),"RENAMED.TXT",&TestAuthority).unwrap();p.put_candidate(&collision,b"case candidate").unwrap();assert_eq!(reconnect.complete(&collision,&p,&TestAuthority).unwrap().reason,"path conflict");
 let removed=reconnect.prepare(&next,"request-delete","logical",2,"delete","",None,"renamed.txt",&TestAuthority).unwrap();assert_eq!(reconnect.complete(&removed,&p,&TestAuthority).unwrap().revision,3);assert!(reconnect.read_current("authorized-scope","logical",&p).is_err());assert_eq!(reconnect.read_history("authorized-scope","logical",1,&p).unwrap(),b"winner");
 let offline=reconnect.prepare(&next,"request-offline","logical",2,"put",&hash(b"resurrect"),Some(b"resurrect".len() as u64),"renamed.txt",&TestAuthority).unwrap();p.put_candidate(&offline,b"resurrect").unwrap();assert_eq!(reconnect.complete(&offline,&p,&TestAuthority).unwrap().status,"conflict");
 let ext=reconnect.prepare(&next,"request-new","new-id",0,"put",&hash(b"external test"),Some(b"external test".len() as u64),"other.txt",&TestAuthority).unwrap();p.put_candidate(&ext,b"external test").unwrap();assert_eq!(reconnect.complete(&ext,&p,&TestAuthority).unwrap().status,"committed");
 // Synthetic foreign write bypassing CS: detect mismatch; never restore silently.
 fs::write(p.root.join(ext.object.as_ref().unwrap()),b"foreign change").unwrap();assert!(reconnect.read_current("authorized-scope","new-id",&p).is_err());assert_eq!(fs::read(p.root.join(ext.object.as_ref().unwrap())).unwrap(),b"foreign change");
 let conflict=reconnect.prepare(&next,"request-external-conflict","new-id",1,"put",&hash(b"local candidate"),Some(b"local candidate".len() as u64),"other.txt",&TestAuthority).unwrap();p.put_candidate(&conflict,b"local candidate").unwrap();let result=reconnect.complete(&conflict,&p,&TestAuthority).unwrap();assert_eq!(result.status,"conflict");assert_eq!(result.reason,"external/provider modification");assert_eq!(fs::read(p.root.join(ext.object.as_ref().unwrap())).unwrap(),b"foreign change");
 println!("authoritative coordinator and weak PUT evidence={}",root.display());
}
#[test]fn coordinator_child(){let Ok(db)=std::env::var("CS_COORD_TEST_DB")else{return};let owner=std::env::var("CS_COORD_TEST_OWNER").unwrap();let mut c=Coordinator::open_fixture(PathBuf::from(db).as_path()).unwrap();match c.acquire("race-scope",&owner,10,&TestAuthority){Ok(_)=>println!("LEASE_WIN"),Err(e)if e.to_string().contains("held")=>println!("LEASE_CONFLICT"),Err(e)=>panic!("{e}")}}
#[test]fn real_two_processes_single_authoritative_lease(){
 let(root,db,_)=fixture("race");let exe=std::env::current_exe().unwrap();let run=|owner:&str|Command::new(&exe).args(["--exact","sync_coordinator::coordinator_child","--nocapture"]).env("CS_COORD_TEST_DB",&db).env("CS_COORD_TEST_OWNER",owner).stdout(Stdio::piped()).spawn().unwrap();
 let(a,b)=(run("A"),run("B"));let logs=[a.wait_with_output().unwrap(),b.wait_with_output().unwrap()];assert!(logs.iter().all(|x|x.status.success()));assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("LEASE_WIN")).count(),1);assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("LEASE_CONFLICT")).count(),1);
 let mut c=Coordinator::open_fixture(&db).unwrap();c.advance_for_test(11).unwrap();let l=c.acquire("race-scope","recovery",10,&TestAuthority).unwrap();assert_eq!(l.token,2);println!("two-process lease recovery evidence={}",root.display());
}


#[cfg(test)]struct DenySource;
#[cfg(test)]impl ScopeAuthority for DenySource{fn permits(&self,_:&str,_:&str,_:Option<&str>,_:Option<&str>,intent:&str)->bool{intent!="source"}}
#[cfg(test)]struct Interleaving<'a>{provider:&'a WeakProvider,db:PathBuf,ran:std::cell::Cell<bool>}
#[cfg(test)]impl ProviderVerifier for Interleaving<'_>{
 fn verify(&self,id:&str,digest:&str,size:u64)->Result<()>{
  if !self.ran.replace(true){let mut other=Coordinator::open_fixture(&self.db)?;other.advance_for_test(15)?;let lease=other.acquire("authorized-scope","interleaved-session",20,&TestAuthority)?;ensure!(lease.token>=2,"new fence missing");}
  self.provider.verify(id,digest,size)
 }
}
#[test]fn provider_verification_runs_outside_transaction_and_fences_stale_writer(){
 let(root,db,p)=fixture("interleaving");let mut a=Coordinator::open_fixture(&db).unwrap();let l=a.acquire("authorized-scope","device-A",10,&TestAuthority).unwrap();let req=a.prepare(&l,"request-io","logical",0,"put",&hash(b"candidate"),Some(b"candidate".len() as u64),"file.txt",&TestAuthority).unwrap();p.put_candidate(&req,b"candidate").unwrap();
 let verifier=Interleaving{provider:&p,db:db.clone(),ran:std::cell::Cell::new(false)};let o=a.complete(&req,&verifier,&TestAuthority).unwrap();assert!(verifier.ran.get());assert_eq!(o.status,"conflict");assert_eq!(o.reason,"stale fencing token");
 assert!(a.current_version("authorized-scope","device-A","logical",&TestAuthority,&p).is_err());assert_eq!(p.read_verified(req.object.as_ref().unwrap(),&req.digest,req.size.unwrap()).unwrap(),b"candidate");
 let mut b=Coordinator::open_fixture(&db).unwrap();let l=b.acquire("authorized-scope","interleaved-session",20,&TestAuthority).unwrap();let r=b.prepare(&l,"request-valid","logical",0,"put",&hash(b"valid"),Some(b"valid".len() as u64),"file.txt",&TestAuthority).unwrap();p.put_candidate(&r,b"valid").unwrap();assert_eq!(b.complete(&r,&p,&TestAuthority).unwrap().status,"committed");
 assert!(b.prepare(&l,"request-forbidden","logical",1,"move","",None,"other.txt",&DenySource).is_err());
 assert_eq!(b.current_version("authorized-scope","interleaved-session","logical",&TestAuthority,&p).unwrap().revision,1);
 println!("short transaction and source authority evidence={}",root.display());
}

#[cfg(test)]struct DenyAll;#[cfg(test)]impl ScopeAuthority for DenyAll{}
#[test]fn production_clock_not_client_time_and_default_authority_denied(){
 let(root,db,_)=fixture("systemclock");assert!(Coordinator::initialize(&db).is_err());let mut c=Coordinator::open(&db).unwrap();assert!(c.acquire("authorized-scope","session-system",10,&DenyAll).is_err());
 let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;let lease=c.acquire("authorized-scope","session-system",10,&TestAuthority).unwrap();assert!(lease.expires>now&&lease.expires<=now+11);
 assert!(c.release(&lease,&DenyAll).is_err());assert!(c.release(&lease,&TestAuthority).unwrap());println!("service clock/default authority evidence={}",root.display());
}
#[test]fn operation_child(){
 let Ok(db)=std::env::var("CS_COORD_OPERATION_DB")else{return};
 let mode=std::env::var("CS_COORD_OPERATION_MODE").unwrap();let token=std::env::var("CS_COORD_OPERATION_TOKEN").unwrap().parse::<i64>().unwrap();
 let mut c=Coordinator::open_fixture(PathBuf::from(&db).as_path()).unwrap();let p=WeakProvider::new(PathBuf::from(db).parent().unwrap().join("weak")).unwrap();
 let lease=Lease{scope:"authorized-scope".into(),owner:"shared-session".into(),token,expires:0};
 let path=if mode=="move"{"moved.txt"}else{"initial.txt"};
 let r=match c.prepare(&lease,&format!("request-{mode}"),"logical",1,&mode,"",None,path,&TestAuthority){Ok(r)=>r,Err(e)if e.to_string().contains("source path changed")=>{println!("OP_CONFLICT");return},Err(e)=>panic!("{e}")};let out=c.complete(&r,&p,&TestAuthority).unwrap();if out.status=="committed"{println!("OP_WIN")}else{assert_eq!(out.status,"conflict");println!("OP_CONFLICT")}
}
#[test]fn same_session_two_process_move_delete_version_conflict(){
 let(root,db,p)=fixture("operation-race");let mut c=Coordinator::open_fixture(&db).unwrap();let l=c.acquire("authorized-scope","shared-session",100,&TestAuthority).unwrap();
 let req=c.prepare(&l,"request-init","logical",0,"put",&hash(b"original"),Some(b"original".len() as u64),"initial.txt",&TestAuthority).unwrap();p.put_candidate(&req,b"original").unwrap();assert_eq!(c.complete(&req,&p,&TestAuthority).unwrap().revision,1);
 let exe=std::env::current_exe().unwrap();let run=|mode:&str|Command::new(&exe).args(["--exact","sync_coordinator::operation_child","--nocapture"]).env("CS_COORD_OPERATION_DB",&db).env("CS_COORD_OPERATION_MODE",mode).env("CS_COORD_OPERATION_TOKEN",l.token.to_string()).stdout(Stdio::piped()).spawn().unwrap();
 let(a,b)=(run("move"),run("delete"));let logs=[a.wait_with_output().unwrap(),b.wait_with_output().unwrap()];assert!(logs.iter().all(|x|x.status.success()));assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("OP_WIN")).count(),1);assert_eq!(logs.iter().filter(|x|String::from_utf8_lossy(&x.stdout).contains("OP_CONFLICT")).count(),1);
 let final_: (i64,bool,String)=c.db.query_row("SELECT revision,deleted,path FROM file WHERE scope='authorized-scope' AND id='logical'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();assert_eq!(final_.0,2);if !final_.1{assert_eq!(final_.2,"moved.txt");assert_eq!(c.read_current("authorized-scope","logical",&p).unwrap(),b"original")}else{assert!(c.read_current("authorized-scope","logical",&p).is_err())}assert_eq!(c.read_history("authorized-scope","logical",1,&p).unwrap(),b"original");println!("same-session move/delete CAS evidence={}",root.display());
}

#[test]fn size_binding_and_legacy_schema_hold(){
 let(root,db,p)=fixture("size");let mut c=Coordinator::open_fixture(&db).unwrap();let lease=c.acquire("authorized-scope","session-size",20,&TestAuthority).unwrap();
 let r=c.prepare(&lease,"request-wrong-size","logical",0,"put",&hash(b"correct bytes"),Some(1),"doc.txt",&TestAuthority).unwrap();
 assert!(p.put_candidate(&r,b"correct bytes").is_err());
 fs::write(p.root.join(r.object.as_ref().unwrap()),b"correct bytes").unwrap(); // external provider write
 let x=c.complete(&r,&p,&TestAuthority).unwrap();assert_eq!(x.status,"conflict");assert_eq!(x.reason,"candidate missing or corrupt");assert!(c.current_version("authorized-scope","session-size","logical",&TestAuthority,&p).is_err());
 let old=root.join("old-schema.sqlite");let raw=Connection::open(&old).unwrap();raw.execute_batch("CREATE TABLE legacy_data(id INTEGER); INSERT INTO legacy_data VALUES(7); PRAGMA user_version=1;").unwrap();drop(raw);
 assert!(Coordinator::open(&old).is_err());let raw=Connection::open(&old).unwrap();let saved:i64=raw.query_row("SELECT id FROM legacy_data",[],|r|r.get(0)).unwrap();assert_eq!(saved,7);
 println!("size binding/legacy schema hold evidence={}",root.display());
}

#[path="managed_catalog.rs"] mod managed_catalog;
pub use managed_catalog::{CatalogAuthority,CatalogChange,CatalogEntry,CatalogPage,CatalogPager,compare_catalog_entry};
#[path="managed_typed_directory.rs"] mod managed_typed_directory;
pub use managed_typed_directory::{Directory,DirectoryRequest,DirectoryOutcome,TypedEntry,TypedPage,TypedPager};
