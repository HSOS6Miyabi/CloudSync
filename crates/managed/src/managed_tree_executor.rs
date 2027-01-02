//! Coordinator-managed remote-side tree actions. This is an explicit internal
//! executor candidate, not a public route, account entry point, or legacy mode.
//! Local download/replace/move/delete still require the separately verified local
//! filesystem executor. Empty directories require typed catalog metadata, not
//! synthetic file objects. A provider ordinary PUT is never called a CAS.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension};
use std::{fs,io,path::{Path,PathBuf}};
use cloudsync_base::{model,ordinary_file::{self,Identity,StagingArea},ordinary_file::coordinated::ObjectStore,sync_coordinator::{Coordinator,Lease,Request,ScopeAuthority,CatalogAuthority,RecoveredReceipt}};
use crate::{managed_store::StoreProvider,managed_tree_plan::TreeAction};
use cloudsync_store::remote_store::Store;
#[derive(Clone,Debug,PartialEq,Eq)]pub(crate) enum Apply{Committed,Conflict,Pending,Paused,Deferred}
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]#[serde(deny_unknown_fields)]enum LocalCondition{Missing{path:String},Moved{from:String,to:String,digest:String,size:u64}}
struct Pending{request:Request,stage:Option<String>,condition:Option<LocalCondition>,policy:u64}
pub(crate) struct RemoteExecutor{root:PathBuf,state:PathBuf,db:Connection,scope:String,owner:String,authority_id:String,limit:u64,root_key:String,state_key:String}
fn plain(p:&Path,dir:bool)->Result<fs::Metadata>{let m=fs::symlink_metadata(p)?;ensure!(!m.file_type().is_symlink()&&if dir{m.is_dir()}else{m.is_file()},"unsafe executor storage");#[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"executor storage is reparse");}Ok(m)}
impl RemoteExecutor{
 pub(crate) fn open(root:&Path,state:&Path,scope:&str,owner:&str,authority_id:&str,limit:u64,initialize:bool)->Result<Self>{
   plain(root,true)?;let root=root.canonicalize()?;ensure!(limit>0&&ordinary_file::valid_digest(authority_id)&&!scope.is_empty()&&!owner.is_empty(),"invalid binding");
   if initialize{
      ensure!(!state.exists(),"executor state already exists");
      #[cfg(windows)] cloudsync_base::managed_local_security::create_private(state)?;
      #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;fs::DirBuilder::new().mode(0o700).create(state)?;}
      #[cfg(not(any(windows,unix)))] anyhow::bail!("private executor storage unavailable");
   }
   plain(state,true)?;
   #[cfg(windows)] cloudsync_base::managed_local_security::private_dir(state)?;
   let state=state.canonicalize()?;ensure!(!state.starts_with(&root)&&!root.starts_with(&state),"state/workspace overlap");
   let path=state.join("remote-outbox.sqlite");if initialize{#[cfg(windows)]{drop(cloudsync_base::managed_local_security::open_move_locked(&path,true)?);cloudsync_base::managed_local_security::create_private(&state.join("objects"))?;}#[cfg(not(windows))]{fs::OpenOptions::new().create_new(true).write(true).open(&path)?;fs::create_dir(state.join("objects"))?;}}else{plain(&path,false)?;plain(&state.join("objects"),true)?;}
   let db=Connection::open(path)?;db.busy_timeout(std::time::Duration::from_secs(10))?;db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;")?;
   let root_key=model::file_key(&root,&plain(&root,true)?);let state_key=model::file_key(&state,&plain(&state,true)?);ensure!(!root_key.is_empty()&&!state_key.is_empty(),"executor root identity unavailable");
   let binding=serde_json::to_string(&(root.to_str().context("invalid root")?,scope,owner,authority_id,&root_key,&state_key))?;
   if initialize{db.execute_batch("CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL);CREATE TABLE op(id TEXT PRIMARY KEY,request TEXT NOT NULL,stage TEXT,condition TEXT,policy INTEGER NOT NULL,status TEXT NOT NULL);INSERT INTO meta VALUES('paused','0');")?;db.execute("INSERT INTO meta VALUES('binding',?1)",[&binding])?;}
   else{ensure!(db.query_row("SELECT v FROM meta WHERE k='binding'",[],|r|r.get::<_,String>(0))?==binding,"executor binding changed");}
   Ok(Self{root,state,db,scope:scope.into(),owner:owner.into(),authority_id:authority_id.into(),limit,root_key,state_key})
 }
 fn verify(&self)->Result<()>{ensure!(model::file_key(&self.root,&plain(&self.root,true)?)==self.root_key&&model::file_key(&self.state,&plain(&self.state,true)?)==self.state_key,"executor roots replaced");#[cfg(windows)] cloudsync_base::managed_local_security::private_dir(&self.state)?;Ok(())}
 pub(crate) fn pause(&self,on:bool)->Result<()>{self.verify()?;self.db.execute("UPDATE meta SET v=?1 WHERE k='paused'",[if on{"1"}else{"0"}])?;Ok(())}
 fn paused(&self)->Result<bool>{self.verify()?;Ok(self.db.query_row("SELECT v FROM meta WHERE k='paused'",[],|r|r.get::<_,String>(0))?=="1")}
 fn source(&self,path:&str)->Result<PathBuf>{ensure!(model::valid_path(path),"invalid local action path");let p=self.root.join(path);plain(&p,false)?;let exact=p.canonicalize()?;ensure!(exact==p&&exact.starts_with(&self.root),"source path is aliased");Ok(exact)}
 fn absent(&self,path:&str)->Result<bool>{ensure!(model::valid_path(path),"invalid missing path");let mut p=self.root.clone();let mut parts=path.split('/').peekable();while let Some(part)=parts.next(){p.push(part);match fs::symlink_metadata(&p){Err(e)if e.kind()==io::ErrorKind::NotFound=>return Ok(true),Err(e)=>return Err(e.into()),Ok(_)=>{if parts.peek().is_some(){plain(&p,true)?;ensure!(p.canonicalize()?==p,"aliased missing-path parent");}else{return Ok(false)}}}}Ok(false)}
 fn condition_holds(&self,condition:&LocalCondition)->Result<bool>{match condition{LocalCondition::Missing{path}=>self.absent(path),LocalCondition::Moved{from,to,digest,size}=>{if !self.absent(from)?{return Ok(false)}let p=self.source(to)?;let mut f=fs::File::open(p)?;let got=ordinary_file::copy_checked(&mut f,&mut io::sink(),*size)?;Ok(got.digest==*digest&&got.size==*size)}}}
 fn pending(&self)->Result<Vec<Pending>>{let mut q=self.db.prepare("SELECT request,stage,condition,policy FROM op WHERE status='pending' ORDER BY id")?;let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,u64>(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;rows.into_iter().map(|(r,stage,condition,policy)|Ok(Pending{request:serde_json::from_str(&r)?,stage,condition:condition.map(|c|serde_json::from_str(&c)).transpose()?,policy})).collect()}
 fn candidate_path(&self,stage:&str)->Result<PathBuf>{ensure!(stage.len()==32&&stage.bytes().all(|b|b.is_ascii_hexdigit()),"invalid outbox stage ID");let p=self.state.join("objects").join(stage);plain(&p,false)?;ensure!(p.canonicalize()?==p,"outbox stage aliased");#[cfg(windows)] cloudsync_base::managed_local_security::private_file(&p)?;Ok(p)}
 fn set_result(&self,r:&Request,proof:RecoveredReceipt)->Result<Apply>{let status=proof.outcome.status.as_str();ensure!(matches!(status,"committed"|"conflict"),"unknown receipt");if status=="committed"{ensure!(proof.candidate_verified,"commit bytes not verified");}let changed=self.db.execute("UPDATE op SET status=?1 WHERE id=?2 AND status='pending'",params![status,r.request])?;ensure!(changed==1,"outbox state changed");Ok(if status=="committed"{Apply::Committed}else{Apply::Conflict})}
 fn run_pending(&self,c:&mut Coordinator,store:Store,authority:&impl CatalogAuthority,p:&Pending,stop_after_commit:bool)->Result<Apply>{
   self.verify()?;let r=&p.request;ensure!(r.scope==self.scope&&r.owner==self.owner&&authority.permits(&self.scope,&self.owner,Some(&r.logical),Some(&r.path),&r.intent),"outbox action unauthorized");
   let provider=StoreProvider::open(store,&self.scope,&r.logical,&r.path,&self.authority_id,&self.state,self.limit,false)?;
   if authority.policy_revision(&self.scope,&self.owner)!=Some(p.policy){return Ok(Apply::Deferred)}
   if let Some(proof)=c.recover_receipt(&self.scope,&self.owner,r,&provider,authority)?{return self.set_result(r,proof)}
   if let Some(condition)=p.condition.as_ref(){if !self.condition_holds(condition)?{return Ok(Apply::Deferred)}}
   if r.intent=="put"{
      let pth=self.candidate_path(p.stage.as_deref().context("outbox lost durable stage")?)?;let temp=tempfile::tempdir_in(&self.state)?;let area=StagingArea::create(&temp.path().join("stage"))?;let stage=area.snapshot(&pth,self.limit)?;
      ensure!(stage.identity().digest==r.digest&&Some(stage.identity().size)==r.size&&provider.permits(&self.scope,&r.logical,&r.path),"persisted stage identity mismatch");provider.publish_candidate(r,&stage)?;
   }else{ensure!(p.stage.is_none(),"unexpected stage for metadata action")}
   let _=c.complete(r,&provider,authority)?;
   if stop_after_commit{return Ok(Apply::Pending)}
   let proof=c.recover_receipt(&self.scope,&self.owner,r,&provider,authority)?.context("commit receipt not confirmed")?;self.set_result(r,proof)
 }
 pub(crate) fn resume(&self,c:&mut Coordinator,store:Store,a:&impl CatalogAuthority)->Result<Vec<Apply>>{if self.paused()?{return Ok(vec![Apply::Paused])}self.pending()?.iter().map(|p|self.run_pending(c,store.clone(),a,p,false)).collect()}
 pub(crate) fn execute(&self,c:&mut Coordinator,lease:&Lease,store:Store,a:&impl CatalogAuthority,policy:u64,action:&TreeAction,stop_after_commit:bool)->Result<Apply>{
   if self.paused()?{return Ok(Apply::Paused)}if policy==0||a.policy_revision(&self.scope,&self.owner)!=Some(policy){return Ok(Apply::Deferred)}ensure!(self.pending()?.is_empty(),"recover pending action before new mutation");ensure!(lease.scope==self.scope&&lease.owner==self.owner,"executor lease belongs to another device");
   let(id,path,expected,intent,content)=match action{
     TreeAction::CreateRemote{path,bytes}=>(uuid::Uuid::new_v4().simple().to_string(),path.as_str(),0,"put",Some(bytes)),
     TreeAction::Upload{logical,path,expected_revision,bytes}=>(logical.clone(),path.as_str(),*expected_revision,"put",Some(bytes)),
     TreeAction::MoveRemote{logical,from,to,expected_revision,..}=>{ensure!(a.permits(&self.scope,&self.owner,Some(logical),Some(from),"source"),"move source unauthorized");(logical.clone(),to.as_str(),*expected_revision,"move",None)},
     TreeAction::DeleteRemote{logical,path,expected_revision}=>(logical.clone(),path.as_str(),*expected_revision,"delete",None),
     TreeAction::Conflict{..}=>return Ok(Apply::Conflict),_=>return Ok(Apply::Deferred),
   };
   ensure!(model::valid_path(path)&&a.permits(&self.scope,&self.owner,Some(&id),Some(path),intent),"planned remote action unauthorized");
   let condition=match action{TreeAction::DeleteRemote{path,..}=>Some(LocalCondition::Missing{path:path.clone()}),TreeAction::MoveRemote{from,to,bytes,..}=>Some(LocalCondition::Moved{from:from.clone(),to:to.clone(),digest:bytes.digest.clone(),size:bytes.size}),_=>None};
   if let Some(check)=condition.as_ref(){if !self.condition_holds(check)?{return Ok(Apply::Deferred)}}
   let stage_id=if let Some(content)=content{
      ensure!(content.size<=self.limit,"planned object exceeds budget");let source=self.source(path)?;let temp=tempfile::tempdir_in(&self.state)?;let area=StagingArea::create(&temp.path().join("staging"))?;let st=area.snapshot(&source,self.limit)?;ensure!(st.identity()==content,"local changed after planning");let sid=uuid::Uuid::new_v4().simple().to_string();let archive=self.state.join("objects").join(&sid);
      #[cfg(windows)]{
       let tmp=self.state.join("objects").join(format!(".tmp-{}",uuid::Uuid::new_v4().simple()));
       let mut t=cloudsync_base::managed_local_security::open_move_locked(&tmp,true)?;
       let published=(||->Result<()>{st.read_verified(&mut t)?;t.sync_all()?;cloudsync_base::managed_local_security::private_file_locked(&t)?;cloudsync_base::managed_local_security::rename_locked(&t,&archive)?;Ok(())})();
       if let Err(err)=published{let _=cloudsync_base::managed_local_security::delete_locked(&t);return Err(err);}
      }
      #[cfg(not(windows))]{let mut t=tempfile::NamedTempFile::new_in(self.state.join("objects"))?;st.read_verified(&mut t)?;t.as_file().sync_all()?;t.persist_noclobber(&archive).map_err(|e|anyhow::anyhow!("durable stage publication: {}",e.error))?;}
      Some(sid)
   }else{None};
   let rid=uuid::Uuid::new_v4().simple().to_string();let r=c.prepare(lease,&rid,&id,expected,intent,content.map_or("",|x|x.digest.as_str()),content.map(|x|x.size),path,a)?;
   self.db.execute("INSERT INTO op VALUES(?1,?2,?3,?4,?5,'pending')",params![r.request,serde_json::to_string(&r)?,stage_id,condition.as_ref().map(serde_json::to_string).transpose()?,policy])?;
   self.run_pending(c,store,a,&Pending{request:r,stage:stage_id,condition,policy},stop_after_commit)
 }
}
#[cfg(test)]mod tests{
 use cloudsync_store::remote_store::OpenStore;
 use super::*;use cloudsync_base::sync_coordinator::{CatalogAuthority,CatalogPager,DirectoryRequest,TypedPager,TypedEntry,ProviderVerifier};
 struct Permit;impl ScopeAuthority for Permit{fn permits(&self,s:&str,o:&str,_:Option<&str>,p:Option<&str>,_:&str)->bool{s=="tree"&&matches!(o,"A"|"B")&&p.is_none_or(|x|x.starts_with("selected/"))}}impl CatalogAuthority for Permit{fn policy_revision(&self,s:&str,o:&str)->Option<u64>{self.permits(s,o,None,None,"catalog").then_some(1)}}
 fn contract(store:Store,base:&Path){
   let root_a=base.join("a");let root_b=base.join("b");let work=base.join("work");fs::create_dir(&root_a).unwrap();fs::create_dir(&root_b).unwrap();fs::create_dir(&work).unwrap();fs::create_dir_all(root_a.join("selected/docs/empty")).unwrap();fs::create_dir_all(root_b.join("selected/docs/empty")).unwrap();let aid=model::digest(b"synthetic authority");let _=StoreProvider::open(store.clone(),"tree","bootstrap","selected/bootstrap",&aid,&work,1024,true).unwrap();let db=base.join("authority.sqlite");Coordinator::initialize(&db).unwrap();let mut c=Coordinator::open(&db).unwrap();let la=c.acquire("tree","A",120,&Permit).unwrap();c.enable_typed_directories(&la,&Permit).unwrap();let dirreq=|lease:&Lease,id:&str,logical:&str,expected:i64,intent:&str,path:&str|DirectoryRequest{request:id.into(),scope:lease.scope.clone(),owner:lease.owner.clone(),token:lease.token,logical:logical.into(),expected,intent:intent.into(),path:path.into()};let dir_provider=StoreProvider::open(store.clone(),"tree","dir-docs","selected/docs",&aid,&work,1024,false).unwrap();assert_eq!(c.directory_change(&dirreq(&la,"mkdir-docs","dir-docs",0,"mkdir","selected/docs"),&Permit,&dir_provider).unwrap().status,"committed");assert_eq!(c.directory_change(&dirreq(&la,"mkdir-empty","dir-empty",0,"mkdir","selected/docs/empty"),&Permit,&dir_provider).unwrap().status,"committed");let state_a=base.join("state-a");let state_b=base.join("state-b");let a=RemoteExecutor::open(&root_a,&state_a,"tree","A",&aid,1024,true).unwrap();let b=RemoteExecutor::open(&root_b,&state_b,"tree","B",&aid,1024,true).unwrap();let path="selected/docs/doc";let v1=b"earlier A physical";fs::write(root_a.join(path),v1).unwrap();let bytes=Identity{size:v1.len() as u64,digest:model::digest(v1)};a.pause(true).unwrap();assert_eq!(a.execute(&mut c,&la,store.clone(),&Permit,1,&TreeAction::CreateRemote{path:path.into(),bytes:bytes.clone()},false).unwrap(),Apply::Paused);a.pause(false).unwrap();assert_eq!(a.execute(&mut c,&la,store.clone(),&Permit,2,&TreeAction::CreateRemote{path:path.into(),bytes:bytes.clone()},false).unwrap(),Apply::Deferred);assert_eq!(a.execute(&mut c,&la,store.clone(),&Permit,1,&TreeAction::CreateRemote{path:path.into(),bytes:bytes.clone()},true).unwrap(),Apply::Pending);drop(a);drop(c);
   let a=RemoteExecutor::open(&root_a,&state_a,"tree","A",&aid,1024,false).unwrap();let mut c=Coordinator::open(&db).unwrap();assert_eq!(a.resume(&mut c,store.clone(),&Permit).unwrap(),vec![Apply::Committed]);assert!(a.resume(&mut c,store.clone(),&Permit).unwrap().is_empty());let mut pager=CatalogPager::open(&c,"tree","A",&Permit).unwrap();let first=pager.page(&c,"tree","A",&Permit,10).unwrap().entries.remove(0);assert_eq!(first.revision,1);let p1=StoreProvider::open(store.clone(),"tree",&first.logical,path,&aid,&work,1024,false).unwrap();let old=c.current_version("tree","A",&first.logical,&Permit,&p1).unwrap();c.release(&la,&Permit).unwrap();let lb=c.acquire("tree","B",120,&Permit).unwrap();let v2=b"later B physical";fs::write(root_b.join(path),v2).unwrap();let bytes=Identity{size:v2.len() as u64,digest:model::digest(v2)};assert_eq!(b.execute(&mut c,&lb,store.clone(),&Permit,1,&TreeAction::Upload{logical:first.logical.clone(),path:path.into(),expected_revision:first.revision,bytes},false).unwrap(),Apply::Committed);let p2=StoreProvider::open(store.clone(),"tree",&first.logical,path,&aid,&work,1024,false).unwrap();let new=c.current_version("tree","B",&first.logical,&Permit,&p2).unwrap();fs::rename(root_b.join(path),root_b.join("selected/docs/moved")).unwrap();assert_eq!(b.execute(&mut c,&lb,store.clone(),&Permit,1,&TreeAction::MoveRemote{logical:first.logical.clone(),from:path.into(),to:"selected/docs/moved".into(),expected_revision:2,bytes:Identity{size:v2.len() as u64,digest:model::digest(v2)}},false).unwrap(),Apply::Committed);fs::rename(root_b.join("selected/docs"),root_b.join("selected/renamed")).unwrap();let dp=StoreProvider::open(store.clone(),"tree","dir-docs","selected/renamed",&aid,&work,1024,false).unwrap();assert_eq!(c.directory_change(&dirreq(&lb,"move-docs","dir-docs",1,"move_dir","selected/renamed"),&Permit,&dp).unwrap().status,"committed");let mut typed=TypedPager::open(&c,"tree","B",&Permit).unwrap();let page=typed.page(&c,"tree","B",&Permit,10).unwrap();assert_eq!(page.entries.len(),3);assert!(page.entries.iter().any(|x|matches!(x,TypedEntry::File(f)if f.path=="selected/renamed/moved"&&f.revision==4)));assert!(page.entries.iter().any(|x|matches!(x,TypedEntry::Directory(d)if d.path=="selected/renamed/empty")));
   fs::remove_file(root_b.join("selected/renamed/moved")).unwrap();assert_eq!(b.execute(&mut c,&lb,store.clone(),&Permit,1,&TreeAction::DeleteRemote{logical:first.logical,path:"selected/renamed/moved".into(),expected_revision:4},false).unwrap(),Apply::Committed);fs::remove_dir(root_b.join("selected/renamed/empty")).unwrap();assert_eq!(c.directory_change(&dirreq(&lb,"remove-empty","dir-empty",2,"rmdir","selected/renamed/empty"),&Permit,&dp).unwrap().status,"committed");fs::remove_dir(root_b.join("selected/renamed")).unwrap();assert_eq!(c.directory_change(&dirreq(&lb,"remove-docs","dir-docs",2,"rmdir","selected/renamed"),&Permit,&dp).unwrap().status,"committed");p1.verify(&old.object,&old.digest,old.size).unwrap();p2.verify(&new.object,&new.digest,new.size).unwrap();assert_eq!(store.list(".cloudsync-managed-v1/objects").unwrap().len(),2);
 }
 #[test]fn actual_remote_executor_paused_lost_receipt_then_two_device_update_move_tombstone(){let t=tempfile::tempdir().unwrap();let peer=t.path().join("remote");fs::create_dir(&peer).unwrap();contract(Store::Local(peer),t.path());}
 #[ignore = "needs a storage server: CLOUDSYNC_MANAGED_TREE_FIXTURE_CONFIG"]
 #[test]fn mature_managed_tree_executor_fixture(){
    let cfg=PathBuf::from(std::env::var_os("CLOUDSYNC_MANAGED_TREE_FIXTURE_CONFIG").expect("CLOUDSYNC_MANAGED_TREE_FIXTURE_CONFIG"));let config=cloudsync_store::remote_store::Config::read(&cfg).unwrap();assert!(matches!(config.backend.as_str(),"s3"|"webdav"|"sftp"|"ftp"|"ftps")&&config.credentials.is_empty());let endpoint=config.options.get("endpoint").unwrap();let url=reqwest::Url::parse(endpoint).unwrap();assert_eq!(url.host_str(),Some("127.0.0.1"));let root=tempfile::tempdir().unwrap();contract(config.open().unwrap(),root.path());println!("MATURE_MANAGED_TREE_EXECUTOR_OK {}",config.backend);
 }
}
