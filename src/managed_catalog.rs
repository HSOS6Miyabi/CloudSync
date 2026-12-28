//! Bounded authority catalog candidate. Snapshot IDs identify a verified
//! authorized view, never grant permission or replace actual scope checks.
use super::*;
use serde::{Serialize,Deserialize};
const MAX_CATALOG_ROWS:usize=100_000;
const MAX_PAGE:usize=512;
pub trait CatalogAuthority:ScopeAuthority{
 fn policy_revision(&self,_scope:&str,_session:&str)->Option<u64>{None}
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogEntry{pub logical:String,pub revision:i64,pub path:String,pub digest:String,pub size:u64,pub tombstone:bool}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogPage{pub snapshot:String,pub policy_revision:u64,pub entries:Vec<CatalogEntry>,pub next:Option<usize>}
struct Snapshot{revision:u64,id:String,entries:Vec<CatalogEntry>}
/// Server-owned, bounded authorized projection. Never serialize scope generation,
/// raw query keys, hidden counts or this state. One pager belongs to one session.
/// The caller must cap concurrent pagers, expire them and not route this directly.
pub struct CatalogPager{scope:String,session:String,scope_generation:i64,snapshot:Snapshot,next:usize}
impl CatalogPager{
 pub fn open(c:&Coordinator,scope:&str,session:&str,a:&impl CatalogAuthority)->Result<Self>{
   let (scope_generation,snapshot)=c.catalog_generation_snapshot(scope,session,a)?;
   Ok(Self{scope:scope.into(),session:session.into(),scope_generation,snapshot,next:0})
 }
 pub fn page(&mut self,c:&Coordinator,scope:&str,session:&str,a:&impl CatalogAuthority,limit:usize)->Result<CatalogPage>{
   ensure!(scope==self.scope&&session==self.session&&a.permits(scope,session,None,None,"catalog"),"unauthorized catalog continuation");
   ensure!((1..=MAX_PAGE).contains(&limit),"invalid catalog page limit");
   ensure!(a.policy_revision(scope,session)==Some(self.snapshot.revision),"catalog changed; refresh authorized snapshot");
   let generation=c.catalog_generation(scope)?;
   if generation!=self.scope_generation{
      // Rebuild only after committed changes. A hidden-only change must not
      // invalidate the authorized view or expose its count. Never expose epoch.
      let (new_generation,visible)=c.catalog_generation_snapshot(scope,session,a)?;
      ensure!(visible.id==self.snapshot.id,"catalog changed; refresh authorized snapshot");
      self.scope_generation=new_generation;
   }
   let start=self.next;let end=start.saturating_add(limit).min(self.snapshot.entries.len());
   let entries=self.snapshot.entries[start..end].to_vec();
   ensure!(a.permits(scope,session,None,None,"catalog")&&a.policy_revision(scope,session)==Some(self.snapshot.revision)&&entries.iter().all(|v|a.permits(scope,session,Some(&v.logical),Some(&v.path),"read")),"catalog changed; refresh authorized snapshot");
   ensure!(c.catalog_generation(scope)?==self.scope_generation,"catalog changed; refresh authorized snapshot");
   self.next=end;
   Ok(CatalogPage{snapshot:self.snapshot.id.clone(),policy_revision:self.snapshot.revision,entries,next:(end<self.snapshot.entries.len()).then_some(end)})
 }
}
impl Coordinator{
 fn catalog_generation(&self,scope:&str)->Result<i64>{
   let schema:i64=self.db.query_row("PRAGMA user_version",[],|r|r.get(0))?;
   ensure!(schema==3,"catalog generation requires explicit schema migration");
   let value:Option<i64>=self.db.query_row("SELECT generation FROM catalog_generation WHERE scope=?1",[scope],|r|r.get(0)).optional()?;
   if let Some(n)=value{ensure!(n>0,"invalid catalog generation");Ok(n)}else{
      let has:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM file WHERE scope=?1)",[scope],|r|r.get(0))?;
      ensure!(!has,"catalog generation row missing; explicit repair required");Ok(0)
   }
 }
 fn catalog_generation_snapshot(&self,scope:&str,session:&str,a:&impl CatalogAuthority)->Result<(i64,Snapshot)>{
   ensure!(token_id(scope)&&token_id(session)&&a.permits(scope,session,None,None,"catalog"),"unauthorized catalog scope");
   let tx=self.db.unchecked_transaction()?;
   let generation=self.catalog_generation(scope)?;
   let snapshot=self.catalog_snapshot_keyset(scope,session,a)?;
   tx.commit()?;
   ensure!(self.catalog_generation(scope)?==generation,"catalog changed; refresh authorized snapshot");
   Ok((generation,snapshot))
 }
 fn catalog_snapshot_keyset(&self,scope:&str,session:&str,authority:&impl CatalogAuthority)->Result<Snapshot>{
   let revision=authority.policy_revision(scope,session).filter(|n|*n>0).context("catalog policy revision unavailable")?;
   let mut visible=Vec::new();let mut scanned=0usize;let mut after:(String,String)=(String::new(),String::new());
   loop{
      let mut q=self.db.prepare_cached("SELECT id,revision,path,digest,size,deleted,path_key FROM file WHERE scope=?1 AND (path_key,id)>(?2,?3) ORDER BY path_key,id LIMIT ?4")?;
      let rows=q.query_map(params![scope,&after.0,&after.1,MAX_PAGE as i64],|r|Ok((CatalogEntry{logical:r.get(0)?,revision:r.get(1)?,path:r.get(2)?,digest:r.get(3)?,size:r.get(4)?,tombstone:r.get(5)?},r.get::<_,String>(6)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
      if rows.is_empty(){break}
      scanned=scanned.checked_add(rows.len()).context("catalog bound")?;ensure!(scanned<=MAX_CATALOG_ROWS,"catalog capacity exceeded");
      for (row,key) in rows{
        ensure!(token_id(&row.logical)&&row.revision>0&&opaque(&row.digest)&&wps365_sdk::model::valid_path(&row.path)&&!key.is_empty(),"invalid authoritative catalog metadata");
        after=(key,row.logical.clone());
        if authority.permits(scope,session,Some(&row.logical),Some(&row.path),"read"){visible.push(row)}
      }
   }
   ensure!(authority.permits(scope,session,None,None,"catalog")&&authority.policy_revision(scope,session)==Some(revision)&&visible.iter().all(|v|authority.permits(scope,session,Some(&v.logical),Some(&v.path),"read")),"catalog policy changed during snapshot");
   let mut hasher=blake3::Hasher::new();
   serde_json::to_writer(&mut hasher,&(scope,session,revision,&visible))?;
   let id=hasher.finalize().to_hex().to_string();
   Ok(Snapshot{revision,id,entries:visible})
 }
 fn catalog_snapshot(&self,scope:&str,session:&str,authority:&impl CatalogAuthority)->Result<Snapshot>{
   ensure!(token_id(scope)&&token_id(session)&&authority.permits(scope,session,None,None,"catalog"),"unauthorized catalog scope");
   let revision=authority.policy_revision(scope,session).filter(|n|*n>0).context("catalog policy revision unavailable")?;
   let rows={
      let mut query=self.db.prepare("SELECT id,revision,path,digest,size,deleted FROM file WHERE scope=?1 ORDER BY path_key,id LIMIT ?2")?;
      let rows=query.query_map(params![scope,MAX_CATALOG_ROWS as i64+1],|r|Ok(CatalogEntry{logical:r.get(0)?,revision:r.get(1)?,path:r.get(2)?,digest:r.get(3)?,size:r.get(4)?,tombstone:r.get(5)?}))?.collect::<rusqlite::Result<Vec<_>>>()?;
      ensure!(rows.len()<=MAX_CATALOG_ROWS,"catalog scope exceeds bounded inventory; use authoritative generation paging");
      rows
   };
   let mut visible=Vec::new();
   for row in rows{
      ensure!(token_id(&row.logical)&&row.revision>0&&opaque(&row.digest)&&wps365_sdk::model::valid_path(&row.path),"invalid authoritative catalog metadata");
      if authority.permits(scope,session,Some(&row.logical),Some(&row.path),"read"){visible.push(row);}
   }
   ensure!(authority.permits(scope,session,None,None,"catalog")&&authority.policy_revision(scope,session)==Some(revision)&&visible.iter().all(|v|authority.permits(scope,session,Some(&v.logical),Some(&v.path),"read")),"catalog policy changed during snapshot");
   // The authorized view only. Never expose provider object IDs or counts of
   // hidden/disallowed entries. This hash is not an access capability.
   let mut hasher=blake3::Hasher::new();
   serde_json::to_writer(&mut hasher,&(scope,session,revision,&visible))?;
   let identifier=hasher.finalize().to_hex().to_string();
   Ok(Snapshot{revision,id:identifier,entries:visible})
 }
 pub fn catalog_page(&self,scope:&str,session:&str,authority:&impl CatalogAuthority,expected_snapshot:Option<&str>,offset:usize,limit:usize)->Result<CatalogPage>{
   ensure!((1..=MAX_PAGE).contains(&limit),"invalid catalog page limit");
   ensure!(offset==0||expected_snapshot.is_some(),"catalog continuation needs snapshot");
   let snapshot=self.catalog_snapshot(scope,session,authority)?;
   if let Some(wanted)=expected_snapshot{ensure!(opaque(wanted)&&wanted==snapshot.id,"catalog changed; refresh authorized snapshot")}
   ensure!(offset<=snapshot.entries.len(),"invalid catalog offset");
   let end=offset.saturating_add(limit).min(snapshot.entries.len());
   let page=snapshot.entries[offset..end].to_vec();
   Ok(CatalogPage{snapshot:snapshot.id,policy_revision:snapshot.revision,entries:page,next:(end<snapshot.entries.len()).then_some(end)})
 }
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub enum CatalogChange{Same,RemoteMove(String),RemoteUpdate,ExplicitTombstone,Conflict,Unknown}
/// A missing entry never authorizes local deletion. Only an explicit
/// authorized tombstone at an unchanged policy, with a matching local baseline,
/// can become a delete candidate (the caller still needs local policy opt-in).
pub fn compare_catalog_entry(base:&CatalogEntry,current:Option<&CatalogEntry>,same_policy:bool,local_digest:Option<&str>,local_size:Option<u64>,delete_local:bool)->CatalogChange{
   let Some(now)=current else{return CatalogChange::Unknown};
   if !same_policy||now.logical!=base.logical||!token_id(&now.logical)||now.revision<base.revision{return CatalogChange::Unknown}
   let unchanged=local_digest==Some(base.digest.as_str())&&local_size==Some(base.size);
   if now.tombstone{return if delete_local&&unchanged&&now.revision>base.revision{CatalogChange::ExplicitTombstone}else if !unchanged{CatalogChange::Conflict}else{CatalogChange::Unknown}}
   if now.revision==base.revision{return if now==base{CatalogChange::Same}else{CatalogChange::Conflict}}
   if !unchanged{return CatalogChange::Conflict}
   if now.path!=base.path&&now.digest==base.digest&&now.size==base.size{return CatalogChange::RemoteMove(now.path.clone())}
   CatalogChange::RemoteUpdate
}
#[cfg(test)]mod catalog_tests{
 use super::*;use std::cell::Cell;
 struct Auth{revision:Cell<u64>}
 impl ScopeAuthority for Auth{
    fn permits(&self,scope:&str,session:&str,_:Option<&str>,path:Option<&str>,_intent:&str)->bool{
       scope=="test-scope"&&matches!(session,"A"|"B")&&path.is_none_or(|p|session=="A"||p.starts_with("allowed/"))
    }
 }
 impl CatalogAuthority for Auth{fn policy_revision(&self,_:&str,_:&str)->Option<u64>{Some(self.revision.get())}}
 #[test]fn actual_explicit_catalog_migration_and_idempotent_receipt_preserve_history(){
    let root=tempfile::tempdir().unwrap();let peer=root.path().join("provider");fs::create_dir(&peer).unwrap();let provider=WeakProvider::new(peer.clone()).unwrap();let db=root.path().join("state.sqlite");
    Coordinator::initialize(&db).unwrap();let mut c=Coordinator::open(&db).unwrap();let auth=Auth{revision:Cell::new(1)};let lease=c.acquire("test-scope","A",120,&auth).unwrap();
    let bytes=b"migration physical revision";let request=c.prepare(&lease,"initial","doc",0,"put",&hash(bytes),Some(bytes.len() as u64),"allowed/doc",&auth).unwrap();provider.put_candidate(&request,bytes).unwrap();let first=c.complete(&request,&provider,&auth).unwrap();assert_eq!(first.status,"committed");
    // Construct only an owned v2 fixture, never migrate an actual existing DB.
    c.db.execute_batch("DROP INDEX catalog_keyset; DROP TABLE catalog_generation; PRAGMA user_version=2;").unwrap();drop(c);
    let mut c=Coordinator::open(&db).unwrap();assert!(CatalogPager::open(&c,"test-scope","A",&auth).is_err());assert_eq!(c.catalog_page("test-scope","A",&auth,None,0,10).unwrap().entries.len(),1);
    c.migrate_catalog_generation().unwrap();assert!(c.migrate_catalog_generation().is_err());assert_eq!(c.catalog_generation("test-scope").unwrap(),1);
    let count:i64=c.db.query_row("SELECT COUNT(*) FROM history",[],|r|r.get(0)).unwrap();assert_eq!(count,1);assert_eq!(c.complete(&request,&provider,&auth).unwrap(),first);assert_eq!(c.catalog_generation("test-scope").unwrap(),1);
    let ren=c.prepare(&lease,"rename-doc","doc",first.revision,"move","",None,"allowed/moved",&auth).unwrap();assert_eq!(c.complete(&ren,&provider,&auth).unwrap().status,"committed");assert_eq!(c.catalog_generation("test-scope").unwrap(),2);
    assert_eq!(fs::read(peer.join(first.object.unwrap())).unwrap(),bytes);drop(c);let c=Coordinator::open(&db).unwrap();assert_eq!(c.catalog_generation("test-scope").unwrap(),2);let mut pager=CatalogPager::open(&c,"test-scope","A",&auth).unwrap();assert_eq!(pager.page(&c,"test-scope","A",&auth,1).unwrap().entries[0].path,"allowed/moved");
 }
 #[test]fn actual_keyset_generation_authorized_projection_hides_hidden_changes(){
    let root=tempfile::tempdir().unwrap();let repo=root.path().join("provider");fs::create_dir(&repo).unwrap();let provider=WeakProvider::new(repo.clone()).unwrap();
    let db=root.path().join("coord.sqlite");Coordinator::initialize(&db).unwrap();let mut c=Coordinator::open(&db).unwrap();let auth=Auth{revision:Cell::new(1)};
    let lease=c.acquire("test-scope","A",120,&auth).unwrap();
    let put=|c:&mut Coordinator,req:&str,id:&str,path:&str,expected:i64,bytes:&[u8]|{
       let r=c.prepare(&lease,req,id,expected,"put",&hash(bytes),Some(bytes.len() as u64),path,&auth).unwrap();provider.put_candidate(&r,bytes).unwrap();let o=c.complete(&r,&provider,&auth).unwrap();assert_eq!(o.status,"committed");o
    };
    let one=put(&mut c,"new-one","one","allowed/one",0,b"one");let two=put(&mut c,"new-two","two","allowed/two",0,b"two");let hidden=put(&mut c,"new-hidden","hidden","hidden/private",0,b"hidden");
    let mut pager=CatalogPager::open(&c,"test-scope","B",&auth).unwrap();let first=pager.page(&c,"test-scope","B",&auth,1).unwrap();assert_eq!(first.entries[0].logical,"one");
    assert!(pager.page(&c,"test-scope","A",&auth,1).is_err());assert!(pager.page(&c,"another","B",&auth,1).is_err());
    let hidden_new=put(&mut c,"hidden-edit","hidden","hidden/private",hidden.revision,b"private revision two");
    let next=pager.page(&c,"test-scope","B",&auth,1).unwrap();assert_eq!(next.entries[0].logical,"two");assert_eq!(next.snapshot,first.snapshot);assert!(next.next.is_none());
    assert_eq!(fs::read(repo.join(hidden_new.object.unwrap())).unwrap(),b"private revision two");
    let mut pager=CatalogPager::open(&c,"test-scope","B",&auth).unwrap();let _=pager.page(&c,"test-scope","B",&auth,1).unwrap();
    let r=c.prepare(&lease,"delete-two","two",two.revision,"delete","",None,"allowed/two",&auth).unwrap();assert_eq!(c.complete(&r,&provider,&auth).unwrap().status,"committed");
    assert!(pager.page(&c,"test-scope","B",&auth,1).is_err());let mut fresh=CatalogPager::open(&c,"test-scope","B",&auth).unwrap();let all=fresh.page(&c,"test-scope","B",&auth,10).unwrap();assert_eq!(all.entries.len(),2);assert!(all.entries.iter().any(|x|x.logical=="two"&&x.tombstone));
    auth.revision.set(2);assert!(fresh.page(&c,"test-scope","B",&auth,1).is_err());
    assert_eq!(fs::read(repo.join(one.object.unwrap())).unwrap(),b"one");assert_eq!(fs::read(repo.join(two.object.unwrap())).unwrap(),b"two");
 }
 #[test]fn actual_catalog_scoped_tombstone_move_and_stale_page_preserve_local(){
    let root=tempfile::tempdir().unwrap();let repo=root.path().join("provider");fs::create_dir(&repo).unwrap();let provider=WeakProvider::new(repo.clone()).unwrap();
    let db=root.path().join("coord.sqlite");Coordinator::initialize(&db).unwrap();let mut c=Coordinator::open(&db).unwrap();let authority=Auth{revision:Cell::new(1)};
    let lease=c.acquire("test-scope","A",120,&authority).unwrap();
    let put=|c:&mut Coordinator,id:&str,path:&str,bytes:&[u8]|{
       let request=c.prepare(&lease,&format!("new-{id}"),id,0,"put",&hash(bytes),Some(bytes.len() as u64),path,&authority).unwrap();
       provider.put_candidate(&request,bytes).unwrap();let outcome=c.complete(&request,&provider,&authority).unwrap();assert_eq!(outcome.status,"committed");outcome
    };
    let one=put(&mut c,"one","allowed/one",b"physical one");let two=put(&mut c,"two","allowed/two",b"physical two");let hidden=put(&mut c,"hidden","hidden/private",b"not authorized");
    let first=c.catalog_page("test-scope","B",&authority,None,0,1).unwrap();assert_eq!(first.entries.len(),1);assert_eq!(first.entries[0].logical,"one");assert_eq!(first.next,Some(1));
    let second=c.catalog_page("test-scope","B",&authority,Some(&first.snapshot),1,1).unwrap();assert_eq!(second.entries[0].logical,"two");assert!(second.next.is_none());
    let whole=c.catalog_page("test-scope","A",&authority,None,0,10).unwrap();assert_eq!(whole.entries.len(),3);
    assert!(c.catalog_page("test-scope","B",&authority,Some(&whole.snapshot),0,1).is_err());assert!(c.catalog_page("another-scope","B",&authority,None,0,1).is_err());
    let base=first.entries[0].clone();let rename=c.prepare(&lease,"move-one","one",one.revision,"move","",None,"allowed/moved",&authority).unwrap();assert_eq!(c.complete(&rename,&provider,&authority).unwrap().status,"committed");
    assert!(c.catalog_page("test-scope","B",&authority,Some(&first.snapshot),1,1).is_err());
    let new=c.catalog_page("test-scope","B",&authority,None,0,10).unwrap();
    let moved=new.entries.iter().find(|v|v.logical=="one").unwrap();
    assert_eq!(compare_catalog_entry(&base,Some(moved),true,Some(&base.digest),Some(base.size),true),CatalogChange::RemoteMove("allowed/moved".into()));
    let old_moved=moved.clone();let hidden_move=c.prepare(&lease,"move-hidden","one",moved.revision,"move","",None,"hidden/one",&authority).unwrap();assert_eq!(c.complete(&hidden_move,&provider,&authority).unwrap().status,"committed");
    let visible=c.catalog_page("test-scope","B",&authority,None,0,10).unwrap();assert!(visible.entries.iter().all(|v|v.logical!="one"));
    assert_eq!(compare_catalog_entry(&old_moved,None,true,Some(&old_moved.digest),Some(old_moved.size),true),CatalogChange::Unknown);
    let old_two=second.entries[0].clone();let delete=c.prepare(&lease,"delete-two","two",two.revision,"delete","",None,"allowed/two",&authority).unwrap();assert_eq!(c.complete(&delete,&provider,&authority).unwrap().status,"committed");
    let latest=c.catalog_page("test-scope","B",&authority,None,0,10).unwrap();let tomb=latest.entries.iter().find(|v|v.logical=="two").unwrap();assert!(tomb.tombstone);
    assert_eq!(compare_catalog_entry(&old_two,Some(tomb),true,Some(&old_two.digest),Some(old_two.size),false),CatalogChange::Unknown);
    assert_eq!(compare_catalog_entry(&old_two,Some(tomb),true,Some(&old_two.digest),Some(old_two.size),true),CatalogChange::ExplicitTombstone);
    assert_eq!(compare_catalog_entry(&old_two,Some(tomb),true,Some("other"),Some(3),true),CatalogChange::Conflict);
    assert_eq!(compare_catalog_entry(&old_two,Some(tomb),false,Some(&old_two.digest),Some(old_two.size),true),CatalogChange::Unknown);
    authority.revision.set(2);assert!(c.catalog_page("test-scope","B",&authority,Some(&latest.snapshot),0,10).is_err());
    assert_eq!(fs::read(repo.join(one.object.unwrap())).unwrap(),b"physical one");
    assert_eq!(fs::read(repo.join(two.object.unwrap())).unwrap(),b"physical two");
    assert_eq!(fs::read(repo.join(hidden.object.unwrap())).unwrap(),b"not authorized");
 }
}
