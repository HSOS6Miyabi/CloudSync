//! Candidate durable local two-sided ordinary-file transaction engine.
//! Not enabled for existing one-way Direct profiles. Explicit per-path scope
//! and policy revision are required; all old bytes are retained in history.
use anyhow::{Context,Result,ensure};
use rusqlite::{params,Connection,OptionalExtension};
use std::{fs,io,path::{Path,PathBuf}};
use crate::{model, moves::rename_no_replace, ordinary_file::{copy_checked,StagingArea,Identity}, ordinary_reconcile::{plan,DeletePolicy,Plan,Seen,Side}};
#[derive(Debug)]struct Pending{op:String,path:String,dest:Side,revision:u64,before:Option<Identity>,after:Option<Identity>}
pub struct LocalPair{review:crate::sync_decision::Review,left:PathBuf,right:PathBuf,state:PathBuf,db:Connection,limit:u64,left_id:String,right_id:String,state_id:String,_lock:model::ExclusiveLock,_root_claims:model::ordinary_root_claim::RootClaims,source_deferred:std::cell::Cell<bool>}
fn ordinary_dir(path:&Path)->Result<()>{
 let md=fs::symlink_metadata(path)?;ensure!(md.is_dir()&&!md.file_type().is_symlink(),"ordinary directory required");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"reparse directory");}
 Ok(())
}
fn identity(digest:Option<String>,size:Option<i64>)->Result<Option<Identity>>{
 match(digest,size){(None,None)=>Ok(None),(Some(digest),Some(n))=>{ensure!(crate::ordinary_file::valid_digest(&digest),"invalid index digest");Ok(Some(Identity{digest,size:u64::try_from(n)?}))},_=>anyhow::bail!("invalid index identity")}
}
fn columns(i:Option<&Identity>)->Result<(Option<&str>,Option<i64>)>{
 Ok(match i{None=>(None,None),Some(v)=>(Some(&v.digest),Some(i64::try_from(v.size)?))})
}
fn side(s:&str)->Result<Side>{match s{"L"=>Ok(Side::Local),"R"=>Ok(Side::Remote),_=>anyhow::bail!("invalid destination side")}}
fn symbol(s:Side)->&'static str{match s{Side::Local=>"L",Side::Remote=>"R"}}
fn other(s:Side)->Side{match s{Side::Local=>Side::Remote,Side::Remote=>Side::Local}}
fn as_option(s:&Seen)->Option<Option<Identity>>{match s{Seen::File(v)=>Some(Some(v.clone())),Seen::Missing=>Some(None),_=>None}}
impl LocalPair{
 pub fn open(left:&Path,right:&Path,state:&Path,limit:u64)->Result<Self>{
  ordinary_dir(left)?;ordinary_dir(right)?;let left=left.canonicalize()?;let right=right.canonicalize()?;
  ensure!(left!=right&&!left.starts_with(&right)&&!right.starts_with(&left),"overlapping actual roots");
  // Validate state placement before acquiring either root lock; creating a
  // reserved .cloudsync-work/instance.lock never migrates ordinary content.
  let prospective=if state.exists(){ordinary_dir(state)?;state.canonicalize()?}
    else{state.parent().context("state requires existing parent")?.canonicalize()?.join(state.file_name().context("state requires leaf")?)};
  ensure!(!prospective.starts_with(&left)&&!prospective.starts_with(&right)&&!left.starts_with(&prospective)&&!right.starts_with(&prospective),"state overlaps either root");
  let fixed_left=model::file_key(&left,&fs::metadata(&left)?);let fixed_right=model::file_key(&right,&fs::metadata(&right)?);
  let root_claims=model::ordinary_root_claim::RootClaims::acquire([
      model::ordinary_root_claim::RootClaimSpec{canonical:left.clone(),identity:fixed_left.clone()},
      model::ordinary_root_claim::RootClaimSpec{canonical:right.clone(),identity:fixed_right.clone()},
  ]).context("ordinary pair already active or shared workspace root unavailable")?;
  if !state.exists(){
   let parent=state.parent().context("state requires existing parent")?.canonicalize()?;let prospective=parent.join(state.file_name().context("state requires leaf")?);
   ensure!(!prospective.starts_with(&left)&&!prospective.starts_with(&right)&&!left.starts_with(&prospective)&&!right.starts_with(&prospective),"prospective state overlaps either root");
   fs::create_dir(&prospective)?;
  }
  ordinary_dir(state)?;let state=state.canonicalize()?;
  ensure!(!state.starts_with(&left)&&!state.starts_with(&right)&&!left.starts_with(&state)&&!right.starts_with(&state),"state overlaps either root");
  let index=state.join("ordinary-pair.sqlite");let existing_index=index.exists();
  let lock_path=state.join("pair.lock");const MAGIC:&[u8]=b"CS-ORDINARY-PAIR-LOCK-1\n";
  if !index.exists(){
     for item in fs::read_dir(&state)?{ensure!(item?.file_name()=="pair.lock","unknown preexisting state directory");}
  }
  else{ensure!(lock_path.is_file(),"unknown existing state lacks valid pair marker");let md=fs::symlink_metadata(&index)?;ensure!(md.is_file()&&!md.file_type().is_symlink(),"invalid state DB");
       #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"reparse index");}}
  let lock=if lock_path.exists(){
     let md=fs::symlink_metadata(&lock_path)?;ensure!(md.is_file()&&!md.file_type().is_symlink()&&md.len()==MAGIC.len() as u64,"invalid pair lock marker");
     #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(md.file_attributes()&0x400==0,"reparse pair lock");}
     use std::io::Read;
     let f=fs::OpenOptions::new().read(true).write(true).open(&lock_path).context("ordinary pair lock unavailable")?;
     let f=model::ExclusiveLock::try_new(f).context("ordinary pair already active")?;
     let mut marker=vec![0u8;MAGIC.len()];(&*f).read_exact(&mut marker)?;
     ensure!(marker==MAGIC,"unknown pair lock marker");f
  }else{
     use std::io::Write;
     let f=fs::OpenOptions::new().read(true).write(true).create_new(true).open(&lock_path)?;
     let f=model::ExclusiveLock::try_new(f).context("ordinary pair already active")?;
     (&*f).write_all(MAGIC)?;f.sync_all()?;model::sync_dir(&state)?;f
  };
  let id_l=model::file_key(&left,&fs::metadata(&left)?);let id_r=model::file_key(&right,&fs::metadata(&right)?);
  ensure!(!id_l.is_empty()&&!id_r.is_empty()&&id_l!=id_r&&id_l==fixed_left&&id_r==fixed_right,"missing, changed or overlapping physical root identity");
  let binding=serde_json::to_string(&(left.to_string_lossy(),&id_l,right.to_string_lossy(),&id_r))?;
  if existing_index{
     let prior=Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
     let actual:Option<String>=prior.query_row("SELECT value FROM meta WHERE key='binding'",[],|r|r.get(0)).optional()?;
     ensure!(actual.as_deref()==Some(binding.as_str()),"unknown state or state belongs to another physical pair");
  }
  let db=Connection::open(&index)?;
  db.busy_timeout(std::time::Duration::from_secs(10))?;
  db.set_prepared_statement_cache_capacity(64);
  db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
   CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
   CREATE TABLE IF NOT EXISTS baseline(path TEXT PRIMARY KEY,digest TEXT NOT NULL,size INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS ordinary_protected(path TEXT PRIMARY KEY);
   CREATE TABLE IF NOT EXISTS ordinary_path_policy(path TEXT PRIMARY KEY,revision INTEGER NOT NULL);
   CREATE TABLE IF NOT EXISTS pending(path TEXT PRIMARY KEY,op TEXT NOT NULL,dest TEXT NOT NULL,policy INTEGER NOT NULL,before_digest TEXT,before_size INTEGER,after_digest TEXT,after_size INTEGER);")?;

  let old:Option<String>=db.query_row("SELECT value FROM meta WHERE key='binding'",[],|r|r.get(0)).optional()?;
  if let Some(old)=old{ensure!(old==binding,"state belongs to another physical pair")}else{db.execute("INSERT INTO meta VALUES('binding',?1)",[binding])?;}
  for dir in ["history","stages"]{let p=state.join(dir);if !p.exists(){fs::create_dir(&p)?;}ordinary_dir(&p)?;}
  let state_id=model::file_key(&state,&fs::metadata(&state)?);ensure!(!state_id.is_empty(),"missing index directory identity");
  Ok(Self{review:Default::default(),left,right,state,db,limit,left_id:id_l,right_id:id_r,state_id,_lock:lock,_root_claims:root_claims,source_deferred:std::cell::Cell::new(false)})
 }
 fn verify_roots(&self)->Result<()>{self._root_claims.verify()?;for (p,id) in [(&self.left,&self.left_id),(&self.right,&self.right_id),(&self.state,&self.state_id)]{ordinary_dir(p)?;ensure!(p.canonicalize()?==*p&&model::file_key(p,&fs::metadata(p)?)==*id,"physical pair/index replaced");}for name in ["history","stages"]{ordinary_dir(&self.state.join(name))?;}Ok(())}
 pub fn set_paused(&self,paused:bool)->Result<()> {self.db.execute("INSERT INTO meta VALUES('paused',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[if paused{"1"}else{"0"}])?;Ok(())}
 pub fn paused(&self)->Result<bool>{Ok(self.db.query_row("SELECT value FROM meta WHERE key='paused'",[],|r|r.get::<_,String>(0)).optional()?.as_deref()==Some("1"))}
 fn root(&self,side:Side)->&Path{match side{Side::Local=>&self.left,Side::Remote=>&self.right}}
 fn path(&self,side:Side,name:&str,parents:bool)->Result<PathBuf>{
  ensure!(model::valid_path(name),"invalid ordinary relative path");
  let root=self.root(side);ordinary_dir(root)?;let mut p=root.to_owned();let parts:Vec<_>=name.split('/').collect();
  for (i,part) in parts.iter().enumerate(){
   p.push(part);
   match fs::symlink_metadata(&p){
    Ok(m)=>{
     ensure!(!m.file_type().is_symlink(),"ordinary path contains symlink");
     #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"ordinary path contains reparse point");}
     if i+1<parts.len(){ensure!(m.is_dir(),"parent is not an ordinary directory");}
    },
    Err(e) if e.kind()==io::ErrorKind::NotFound=>{if parents&&i+1<parts.len(){fs::create_dir(&p)?;ordinary_dir(&p)?;}},
    Err(e)=>return Err(e.into()),
   }
  }
  if parents{ensure!(p.parent().context("no parent")?.canonicalize()?.starts_with(root),"ordinary parent outside root");}
  Ok(p)
 }
 fn seen_path(&self,p:&Path)->Seen{
  match fs::symlink_metadata(p){
   Err(e) if e.kind()==io::ErrorKind::NotFound=>Seen::Missing,
   Err(e)=>{self.note_scan_deferred(p,&e);Seen::Unknown},
   Ok(m)=>{
    if !m.is_file()||m.file_type().is_symlink(){return Seen::Unknown}
    #[cfg(windows)]{use std::os::windows::fs::MetadataExt;if m.file_attributes()&0x400!=0{return Seen::Unknown}}
    let result=(||->Result<Identity>{ensure!(m.len()<=self.limit,"file exceeds budget");let f=fs::File::open(p)?;
         let v=copy_checked(&mut cloudsync_transfer_io::file::input(&f)?,&mut io::sink(),self.limit)?;
         let after=f.metadata()?;ensure!(v.size==m.len()&&after.len()==m.len()&&after.modified()?==m.modified()?,"file changed while observing");Ok(v)})();
    match result{
      Ok(v)=>{
        if (p.starts_with(&self.left)||p.starts_with(&self.right))&&crate::upload_source::has_waiting_scan(p){
          let key=model::file_key(p,&m);crate::upload_source::scan_resolved(p,&key,v.size);
        }
        Seen::File(v)
      },
      Err(e)=>{self.note_scan_deferred(p,e.as_ref());Seen::Unknown}
    }
   }
  }
 }
 fn note_scan_deferred(&self,p:&Path,e:&(dyn std::error::Error+'static)){
   // An internal history object's I/O is not the user source waiting state.
   if (p.starts_with(&self.left)||p.starts_with(&self.right))&&crate::upload_source::scan_deferred(p,e).is_some(){
       self.source_deferred.set(true);
   }
 }
 fn seen(&self,s:Side,p:&str)->Seen{self.path(s,p,false).map_or(Seen::Unknown,|x|self.seen_path(&x))}
 fn baseline(&self,p:&str)->Result<Option<Identity>>{
  let row:Option<(String,i64)>=self.db.query_row("SELECT digest,size FROM baseline WHERE path=?1",[p],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
  match row{None=>Ok(None),Some((d,n))=>identity(Some(d),Some(n))}
 }
 fn pending(&self,p:&str)->Result<Option<Pending>>{
  let row:Option<(String,String,i64,Option<String>,Option<i64>,Option<String>,Option<i64>)>=self.db.query_row("SELECT op,dest,policy,before_digest,before_size,after_digest,after_size FROM pending WHERE path=?1",[p],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
  row.map(|(op,dest,rev,bd,bs,ad,as_)|{ensure!(op.len()==32&&op.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"invalid pending operation id");Ok(Pending{op,path:p.into(),dest:side(&dest)?,revision:u64::try_from(rev)?,before:identity(bd,bs)?,after:identity(ad,as_)?})}).transpose()
 }
 fn save_pending(&self,r:&Pending)->Result<()>{
  let (bd,bs)=columns(r.before.as_ref())?;let (ad,as_)=columns(r.after.as_ref())?;
  self.db.execute("INSERT INTO pending VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![r.path,r.op,symbol(r.dest),i64::try_from(r.revision)?,bd,bs,ad,as_])?;Ok(())
 }
 fn finish(&mut self,p:&str,actual:Option<&Identity>)->Result<()>{
  // Neither a stale precheck nor an incomplete observation may advance baseline.
  ensure!(as_option(&self.seen(Side::Local,p)).as_ref()==Some(&actual.cloned())&&as_option(&self.seen(Side::Remote,p)).as_ref()==Some(&actual.cloned()),"two-sided state changed before baseline commit");
  let tx=self.db.transaction()?;
  if let Some(v)=actual{tx.execute("INSERT INTO baseline VALUES(?1,?2,?3) ON CONFLICT(path) DO UPDATE SET digest=excluded.digest,size=excluded.size",params![p,v.digest,i64::try_from(v.size)?])?;}
  else{tx.execute("DELETE FROM baseline WHERE path=?1",[p])?;}
  tx.execute("DELETE FROM pending WHERE path=?1",[p])?;tx.commit()?;Ok(())
 }
 fn archive(&self,r:&Pending)->PathBuf{self.state.join("history").join(format!("{}.bin",r.op))}
 fn staging(&self)->Result<StagingArea>{StagingArea::create(&self.state.join("stages").join(uuid::Uuid::new_v4().simple().to_string()))}
 fn restore_if_needed(&self,r:&Pending)->Result<bool>{
  if self.seen(r.dest,&r.path)!=Seen::Missing{return Ok(false)}
  let Some(old)=&r.before else{return Ok(false)};
  let history=self.archive(r);
  if self.seen_path(&history)!=Seen::File(old.clone()){return Ok(false)}
  let area=self.staging()?;let v=area.snapshot(&history,self.limit)?;let dest=self.path(r.dest,&r.path,true)?;
  area.publish_new(v,&dest)?;model::sync_dir(dest.parent().unwrap())?;Ok(true)
 }
 fn recover(&mut self,r:&Pending,revision:u64)->Result<bool>{
  if r.revision!=revision{return Ok(false)}
  if as_option(&self.seen(Side::Local,&r.path)).as_ref()==Some(&r.after)&&as_option(&self.seen(Side::Remote,&r.path)).as_ref()==Some(&r.after){
   self.finish(&r.path,r.after.as_ref())?;return Ok(true)
  }
  let prior=match &r.before{Some(v)=>Seen::File(v.clone()),None=>Seen::Missing};
  let same_prior=self.seen(r.dest,&r.path)==prior;
  if same_prior||self.restore_if_needed(r)?{
   self.db.execute("DELETE FROM pending WHERE path=?1",[&r.path])?;return Ok(true)
  }
  Ok(false) // competing external object: leave durable pending and all bytes.
 }
 pub fn sync_path(&mut self,path:&str,selected:bool,revision:u64,deletes:&DeletePolicy)->Result<Plan>{
  self.sync_scoped_path(path,selected,revision,deletes,&|_|true)
 }
 fn sync_scoped_path(&mut self,path:&str,selected:bool,revision:u64,deletes:&DeletePolicy,included:&impl Fn(&str)->bool)->Result<Plan>{
  match self.sync_scoped_path_inner(path,selected,revision,deletes,included){
    Err(e) if crate::upload_source::is_deferred(e.as_ref())=>{
        self.source_deferred.set(true);Ok(Plan::Deferred)
    },
    other=>other,
  }
 }
 fn sync_scoped_path_inner(&mut self,path:&str,selected:bool,revision:u64,deletes:&DeletePolicy,included:&impl Fn(&str)->bool)->Result<Plan>{
  self.verify_roots()?;ensure!(model::valid_path(path),"invalid sync path");
  if self.paused()?{return Ok(Plan::Deferred)}
  if !selected{
    if self.baseline(path)?.is_some()||self.pending(path)?.is_some(){self.db.execute("INSERT OR IGNORE INTO ordinary_protected VALUES(?1)",[path])?;}
    return Ok(Plan::Deferred)
  }
  if let Some(p)=self.pending(path)?{if !self.recover(&p,revision)?{return Ok(Plan::Conflict)}}
  let base=self.baseline(path)?;let left=self.seen(Side::Local,path);let right=self.seen(Side::Remote,path);
  let old_policy:Option<i64>=self.db.query_row("SELECT revision FROM ordinary_path_policy WHERE path=?1",[path],|r|r.get(0)).optional()?;
  let revision_i=i64::try_from(revision)?;
  if base.is_some()&&old_policy.is_some_and(|p|p!=revision_i)&&(!matches!(left,Seen::File(_))||!matches!(right,Seen::File(_))){
    self.db.execute("INSERT OR IGNORE INTO ordinary_protected VALUES(?1)",[path])?;
  }
  self.db.execute("INSERT INTO ordinary_path_policy VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET revision=excluded.revision",params![path,revision_i])?;
  if matches!(left,Seen::File(_))&&matches!(right,Seen::File(_))||left==Seen::Missing&&right==Seen::Missing{
     self.db.execute("DELETE FROM ordinary_protected WHERE path=?1",[path])?;
  }
  if self.db.query_row("SELECT EXISTS(SELECT 1 FROM ordinary_protected WHERE path=?1)",[path],|r|r.get::<_,bool>(0))?{return Ok(Plan::Deferred)}
  let mut action=plan(base.as_ref(),&left,&right,deletes);
  let mut reviewed=false;
  if self.review.active()&&matches!(right,Seen::File(_))&&(action==Plan::Conflict||left==Seen::Missing&&base.is_some()){
    let local=self.path(Side::Local,path,false)?;
    let remote=self.path(Side::Remote,path,false)?;
    let stamp_l=crate::sync_decision::modified(&local);
    let stamp_r=crate::sync_decision::modified(&remote);
    let key=|p:&Path|fs::symlink_metadata(p).ok().map(|m|model::file_key(p,&m));
    let facts=(revision,key(&local),key(&remote),stamp_l,stamp_r);
    let approved=self.review.ordinary_plan(path,base.as_ref(),&left,&right,action,&facts,
      stamp_l.map_or(0,|d|d.as_secs()),stamp_r.map_or(0,|d|d.as_secs() as i64),true,true)?;
    let Some((decision,copy))=approved else {
      if matches!(left,Seen::File(_)){
        crate::cloud::shell_sync_status(&local,crate::cloud::ShellSyncState::Conflict);
        crate::cloud::notify_sync_result(&local);
      }
      return Ok(Plan::Deferred)
    };
    if copy{
      let sibling=crate::sync_decision::sibling(path)?;
      ensure!(included(&sibling)&&self.seen(Side::Remote,&sibling)==Seen::Missing
        &&self.baseline(&sibling)?.is_none()&&self.pending(&sibling)?.is_none(),"conflict copy is not available");
      let dest=self.path(Side::Local,&sibling,false)?;
      let Seen::File(expected)=&left else{anyhow::bail!("missing conflict source")};
      crate::sync_decision::preserve_sibling(&self.staging()?,&local,&dest,expected)?;
      crate::sync_protocol::emit_activity(&sibling,"conflict",crate::sync_protocol::ItemKind::File,expected.size,
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs());
    }
    action=decision;
    reviewed=matches!(left,Seen::File(_));
  }
  if action==Plan::Deferred&&base.is_some()&&(left==Seen::Missing||right==Seen::Missing){
      self.db.execute("INSERT OR IGNORE INTO ordinary_protected VALUES(?1)",[path])?;
  }
  let (dest,before,after)=match &action{
   Plan::Copy{from,content,expected}=>(other(*from),expected.clone(),Some(content.clone())),
   Plan::Delete{side,expected}=>(*side,Some(expected.clone()),None),
   Plan::Adopt(i)=>{self.finish(path,i.as_ref())?;return Ok(action)},
   _=>return Ok(action),
  };
  let r=Pending{op:uuid::Uuid::new_v4().simple().to_string(),path:path.into(),dest,revision,before,after};
  let stage=self.staging()?;
  let source=other(dest);
  let prepared=if let Some(new)=&r.after{
    let src=self.path(source,path,false)?;let candidate=stage.snapshot(&src,self.limit)?;
    ensure!(candidate.identity()==new,"source changed after planning");Some(candidate)
  }else{ensure!(self.seen(source,path)==Seen::Missing,"source no longer missing");None};
  self.save_pending(&r)?;
  self.verify_roots()?;let target=self.path(dest,path,prepared.is_some()&&r.before.is_none())?;
  // Verify the source again before the first destructive target-side action.
  // The final-stage publication checks it once more; a late edit leaves the
  // existing pending recovery/old-target archive intact, never a false success.
  if let Some(candidate)=prepared.as_ref(){candidate.verify_source()?;}
  if let Some(old)=&r.before{
   ensure!(self.seen_path(&target)==Seen::File(old.clone()),"destination changed before archive");
   let archive=self.archive(&r);rename_no_replace(&target,&archive)?;
   model::sync_dir(target.parent().unwrap())?;model::sync_dir(archive.parent().unwrap())?;
   ensure!(self.seen_path(&archive)==Seen::File(old.clone()),"destination changed during archive; preserved candidate");
  }
  self.verify_roots()?;if let Some(candidate)=prepared{stage.publish_new(candidate,&target)?;model::sync_dir(target.parent().unwrap())?;}
  self.finish(path,r.after.as_ref())?;
  if reviewed{
    let fp=self.path(Side::Local,path,false)?;
    crate::cloud::shell_clear_warning(&fp);
    crate::cloud::notify_sync_result(&fp);
  }
  Ok(action)
 }
}
#[cfg(test)]mod tests{
 use super::*;
 #[test]fn actual_pair_shared_roots_reject_other_state_and_workspace(){
   let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let s=t.path().join("index-a");let other=t.path().join("index-b");
   fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
   let pair=LocalPair::open(&l,&r,&s,1024).unwrap();
   assert!(LocalPair::open(&l,&r,&other,1024).is_err());assert!(!other.exists());
   assert!(LocalPair::open(&r,&l,&other,1024).is_err());assert!(!other.exists());
   assert!(model::Workspace::open(&l,&t.path().join("workspace-other")).is_err());pair.verify_roots().unwrap();
   drop(pair);
   let workspace=model::Workspace::open(&r,&t.path().join("workspace-active")).unwrap();
   assert!(LocalPair::open(&l,&r,&other,1024).is_err());assert!(!other.exists());
   drop(workspace);
   let reopened=LocalPair::open(&l,&r,&s,1024).unwrap();reopened.verify_roots().unwrap();drop(reopened);let next=LocalPair::open(&l,&r,&other,1024).unwrap();next.verify_roots().unwrap();assert!(s.join("ordinary-pair.sqlite").is_file());
 }
 #[test]fn actual_pair_direct_cross_mode_shared_root_rejects_both_directions(){
   // Exact product constructors, no sync calls or remote account. The
   // pre-existing process lock control used Workspace::open directly;
   // this checks that the Direct preflight/normal entry still enforces it.
   let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let ordinary_state=t.path().join("pair-index");let direct_state=t.path().join("direct-index");let dest=t.path().join("direct-peer");
   fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();fs::write(l.join("sentinel"),b"owned cross-mode fixture").unwrap();
   let cfg=crate::remote_store::Config{backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),dest.to_str().unwrap().into())]),credentials:Default::default()};
   let direct=crate::direct::Direct::open(&l,&direct_state,&cfg,true,false,false).unwrap();
   let owner=fs::read(dest.join(".cloudsync-direct/owner.json")).unwrap();
   // Direct owns the common root; ordinary must refuse before creating its
   // own state, not simply fail later during observation. No files uploaded.
   let failed=match LocalPair::open(&l,&r,&ordinary_state,1024){Ok(_)=>panic!("ordinary acquired an active Direct root"),Err(e)=>e};
   assert!(format!("{failed:#}").contains("workspace already active"));assert!(!ordinary_state.exists());assert!(!dest.join("files/sentinel").exists());
   drop(direct);
   // Reversed holder: ordinary owns the common root, Direct must refuse
   // normal reopen with its same legitimate config/index, before sync.
   let pair=LocalPair::open(&l,&r,&ordinary_state,1024).unwrap();pair.verify_roots().unwrap();
   let failed=match crate::direct::Direct::open(&l,&direct_state,&cfg,false,false,false){Ok(_)=>panic!("Direct acquired an active ordinary root"),Err(e)=>e};
   assert!(format!("{failed:#}").contains("workspace or index already in use:"));
   assert_eq!(fs::read(dest.join(".cloudsync-direct/owner.json")).unwrap(),owner);
   assert_eq!(fs::read(l.join("sentinel")).unwrap(),b"owned cross-mode fixture");assert!(!r.join("sentinel").exists());assert!(!dest.join("files/sentinel").exists());
   let baseline:u64=pair.db.query_row("SELECT COUNT(*) FROM baseline",[],|row|row.get(0)).unwrap();
   let pending:u64=pair.db.query_row("SELECT COUNT(*) FROM pending",[],|row|row.get(0)).unwrap();assert_eq!((baseline,pending),(0,0));
   drop(pair);
   // A failed contender must not leave the owner lock permanently held.
   let reopened=crate::direct::Direct::open(&l,&direct_state,&cfg,false,false,false).unwrap();drop(reopened);
   assert_eq!(fs::read(dest.join(".cloudsync-direct/owner.json")).unwrap(),owner);assert_eq!(fs::read(l.join("sentinel")).unwrap(),b"owned cross-mode fixture");
 }
 #[test]fn second_process_lock_worker(){
   let Some(root)=std::env::var_os("CLOUDSYNC_LOCAL_PAIR_LOCK_TEST_ROOT")else{return};
   let root=PathBuf::from(root).canonicalize().unwrap();
   assert!(root.starts_with(std::env::temp_dir().canonicalize().unwrap()));
   assert!(root.file_name().unwrap().to_string_lossy().starts_with("dot-cs-local-pair-"));
   let marker=fs::metadata(root.join("index/pair.lock")).unwrap();
   assert!(marker.is_file()&&marker.len()==b"CS-ORDINARY-PAIR-LOCK-1\n".len() as u64);
   let e=match LocalPair::open(&root.join("L"),&root.join("R"),&root.join("index"),1024*1024){Ok(_)=>panic!("independent process acquired live pair lock"),Err(e)=>e};
   assert!(e.to_string().contains("ordinary pair already active")||e.to_string().contains("ordinary pair lock unavailable"),"{e:#}");
 }
 #[test]fn actual_pair_pause_restart_update_delete_conflict_and_pending_archive(){
  let t=tempfile::Builder::new().prefix("dot-cs-local-pair-").tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let s=t.path().join("index");
  fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
  let a=l.join("a");let b=r.join("a");let both=DeletePolicy{local:true,remote:true};
  let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();assert!(LocalPair::open(&l,&r,&s,1024*1024).is_err());
  let child=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","ordinary_local_pair::tests::second_process_lock_worker","--nocapture","--test-threads=1"]).env("CLOUDSYNC_LOCAL_PAIR_LOCK_TEST_ROOT",t.path()).output().unwrap();
  assert!(child.status.success(),"independent lock worker failed: {}",String::from_utf8_lossy(&child.stderr));
  fs::write(&a,b"local initial").unwrap();assert!(matches!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Copy{from:Side::Local,..}));assert_eq!(fs::read(&b).unwrap(),b"local initial");
  drop(pair);fs::write(&b,b"remote update while stopped").unwrap();
  let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();
  assert!(matches!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Copy{from:Side::Remote,..}));assert_eq!(fs::read(&a).unwrap(),b"remote update while stopped");
  assert!(fs::read_dir(s.join("history")).unwrap().any(|x|fs::read(x.unwrap().path()).unwrap()==b"local initial"));
  pair.set_paused(true).unwrap();fs::write(&a,b"changed while paused").unwrap();drop(pair);
  let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();assert!(pair.paused().unwrap());assert_eq!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Deferred);assert_eq!(fs::read(&b).unwrap(),b"remote update while stopped");
  pair.set_paused(false).unwrap();assert!(matches!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Copy{from:Side::Local,..}));assert_eq!(fs::read(&b).unwrap(),b"changed while paused");
  fs::write(&a,b"L offline conflict").unwrap();fs::write(&b,b"R offline conflict").unwrap();assert_eq!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Conflict);assert_eq!(fs::read(&a).unwrap(),b"L offline conflict");assert_eq!(fs::read(&b).unwrap(),b"R offline conflict");
  // Resolve this synthetic conflict manually, then verify remote deletion.
  fs::write(&a,b"resolved").unwrap();fs::write(&b,b"resolved").unwrap();pair.sync_path("a",true,1,&both).unwrap();
  fs::remove_file(&b).unwrap();assert_eq!(pair.sync_path("a",false,1,&both).unwrap(),Plan::Deferred);assert!(a.exists());
  assert_eq!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Deferred);assert_eq!(fs::read(&a).unwrap(),b"resolved");
  fs::write(&b,b"resolved").unwrap();pair.sync_path("a",true,1,&both).unwrap();fs::remove_file(&b).unwrap();
  assert!(matches!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Delete{side:Side::Local,..}));assert!(!a.exists());
  assert!(fs::read_dir(s.join("history")).unwrap().any(|x|fs::read(x.unwrap().path()).unwrap()==b"resolved"));
  // Actual archive crash window: pending committed, old destination moved,
  // normal process drops before publish. New policy must not recover into scope.
  fs::write(&a,b"base").unwrap();pair.sync_path("a",true,1,&both).unwrap();fs::write(&a,b"next").unwrap();
  let before=pair.baseline("a").unwrap();let after=as_option(&pair.seen(Side::Local,"a")).unwrap();
  let pending=Pending{op:uuid::Uuid::new_v4().simple().to_string(),path:"a".into(),dest:Side::Remote,revision:1,before,after};
  pair.save_pending(&pending).unwrap();rename_no_replace(&b,&pair.archive(&pending)).unwrap();drop(pair);
  let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();assert_eq!(pair.sync_path("a",false,2,&both).unwrap(),Plan::Deferred);assert!(!b.exists());
  assert_eq!(pair.sync_path("a",true,2,&both).unwrap(),Plan::Conflict);assert!(!b.exists());
  // Original approved scope revision resumes: archive remains, both actual bytes match.
  pair.sync_path("a",true,1,&both).unwrap();assert_eq!(fs::read(&b).unwrap(),b"next");assert_eq!(fs::read(pair.archive(&pending)).unwrap(),b"base");
  assert!(pair.pending("a").unwrap().is_none());
  // A deletion suppressed by the old policy must not be retroactively
  // propagated merely by turning that policy on.
  fs::remove_file(&a).unwrap();
  assert_eq!(pair.sync_path("a",true,1,&DeletePolicy::default()).unwrap(),Plan::Deferred);
  assert_eq!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Deferred);assert_eq!(fs::read(&b).unwrap(),b"next");
  fs::write(&a,b"next").unwrap();pair.sync_path("a",true,1,&both).unwrap();fs::remove_file(&a).unwrap();
  assert!(matches!(pair.sync_path("a",true,1,&both).unwrap(),Plan::Delete{side:Side::Remote,..}));assert!(!b.exists());
 }
}

/// Isolated full-tree observation and ordinary file/empty-directory reconcile.
/// Unknown or excluded descendants make a missing parent a conflict rather than
/// a recursive remove. Stable-ID rename optimization is separate; a move can
/// converge by new-file publication before old version archive.
mod tree {
 use super::*;
 use crate::allow_roots::Scope;
 use std::collections::BTreeSet;
 #[derive(Default)]struct Tree{files:BTreeSet<String>,dirs:BTreeSet<String>,guarded:BTreeSet<String>}
 #[derive(Clone,Copy,PartialEq,Eq,Debug)]enum DirState{Directory,File,Missing,Unknown}
 #[derive(Clone,PartialEq,Eq,Debug,Default)]pub(crate) struct TreeReport{pub files_applied:usize,pub dirs_created:usize,pub dirs_removed:usize,pub conflicts:usize,pub deferred:usize,pub paused:bool,pub activities:Vec<(String,&'static str,crate::sync_protocol::ItemKind,u64)>}
 fn covers(parent:&str,path:&str)->bool{parent.is_empty()||parent==path||path.strip_prefix(parent).is_some_and(|s|s.starts_with('/'))}
 fn guarded(keys:&BTreeSet<String>,path:&str)->bool{keys.iter().any(|x|covers(x,path))}
 fn scan(root:&Path,scope:&impl Fn(&str)->Scope)->Tree{
   fn walk(dir:&Path,prefix:&str,tree:&mut Tree,scope:&impl Fn(&str)->Scope){
     let iter=match fs::read_dir(dir){Ok(v)=>v,Err(_)=>{tree.guarded.insert(prefix.to_owned());return}};
     for item in iter{
       let item=match item{Ok(v)=>v,Err(_)=>{tree.guarded.insert(prefix.to_owned());continue}};
       let Some(name)=item.file_name().to_str().map(str::to_owned) else{tree.guarded.insert(prefix.to_owned());continue};
       // Internal index and work directories are never observed as ordinary data.
       if name.eq_ignore_ascii_case(".cloudsync-work"){continue}
       let logical=if prefix.is_empty(){name}else{format!("{prefix}/{name}")};
       if !model::valid_path(&logical){tree.guarded.insert(prefix.to_owned());continue}
       let selected=scope(&logical);
       if selected==Scope::Exclude{tree.guarded.insert(logical);continue}
       let md=match fs::symlink_metadata(item.path()){Ok(v)=>v,Err(_)=>{tree.guarded.insert(logical);continue}};
       #[cfg(windows)]{use std::os::windows::fs::MetadataExt;if md.file_attributes()&0x400!=0{tree.guarded.insert(logical);continue}}
       if md.file_type().is_symlink(){tree.guarded.insert(logical);continue}
       if md.is_dir(){if selected==Scope::Include{tree.dirs.insert(logical.clone());}walk(&item.path(),&logical,tree,scope)}
       else if md.is_file()&&selected==Scope::Include{tree.files.insert(logical);}
       else{tree.guarded.insert(logical);}
     }
   }
   let mut tree=Tree::default();walk(root,"",&mut tree,scope);tree
 }
 impl LocalPair{
   fn dir_state(&self,side:Side,name:&str)->DirState{
     let p=match self.path(side,name,false){Ok(p)=>p,Err(_)=>return DirState::Unknown};
     match fs::symlink_metadata(p){
       Err(e) if e.kind()==io::ErrorKind::NotFound=>DirState::Missing,
       Err(_)=>DirState::Unknown,
       Ok(m) if m.file_type().is_symlink()=>DirState::Unknown,
       Ok(m) if m.is_dir()=>DirState::Directory,
       Ok(m) if m.is_file()=>DirState::File,
       Ok(_)=>DirState::Unknown,
     }
   }
   fn baseline_paths(&self,sql:&str)->Result<BTreeSet<String>>{
      Ok(self.db.prepare(sql)?.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<_>>()?)
   }
   pub(crate) fn sync_tree(&mut self,scope:&impl Fn(&str)->Scope,revision:u64,deletes:&DeletePolicy)->Result<TreeReport>{
     self.verify_roots()?;let mut report=TreeReport::default();
     if self.paused()?{report.paused=true;return Ok(report)}
     self.db.execute_batch("CREATE TABLE IF NOT EXISTS baseline_dirs(path TEXT PRIMARY KEY);")?;
     let left=scan(&self.left,scope);let right=scan(&self.right,scope);
     let base_files=self.baseline_paths("SELECT path FROM baseline")?;
     let base_dirs=self.baseline_paths("SELECT path FROM baseline_dirs")?;
     let pending=self.baseline_paths("SELECT path FROM pending")?;
     let rev=i64::try_from(revision)?;
     let old_policy:Option<String>=self.db.query_row("SELECT value FROM meta WHERE key='tree_policy'",[],|r|r.get(0)).optional()?;
     let rev_str=rev.to_string();
     let changed=old_policy.as_deref().is_some_and(|x|x!=rev_str);
     let existing_protected=self.baseline_paths("SELECT path FROM ordinary_protected")?;
     let mut protect_adds=Vec::<String>::new();
     let mut protect_dels=Vec::<String>::new();
     for p in base_files.iter().chain(base_dirs.iter()){
        let inc=scope(p)==Scope::Include;
        if !inc{
          if !existing_protected.contains(p){protect_adds.push(p.clone());}
          continue;
        }
        if !changed&&!existing_protected.contains(p){continue;}
        let both_present= if base_dirs.contains(p){self.dir_state(Side::Local,p)==DirState::Directory&&self.dir_state(Side::Remote,p)==DirState::Directory}
          else{matches!(self.seen(Side::Local,p),Seen::File(_))&&matches!(self.seen(Side::Remote,p),Seen::File(_))};
        if changed&&!both_present{if !existing_protected.contains(p){protect_adds.push(p.clone());}}
        else if both_present&&existing_protected.contains(p){protect_dels.push(p.clone());}
     }
     {
       let tx=self.db.unchecked_transaction()?;
       if !protect_adds.is_empty(){
         let mut ins=tx.prepare_cached("INSERT OR IGNORE INTO ordinary_protected VALUES(?1)")?;
         for p in &protect_adds{ins.execute([p])?;}
       }
       if !protect_dels.is_empty(){
         let mut del=tx.prepare_cached("DELETE FROM ordinary_protected WHERE path=?1")?;
         for p in &protect_dels{del.execute([p])?;}
       }
       if old_policy.as_deref()!=Some(rev_str.as_str()){
         tx.execute("INSERT INTO meta VALUES('tree_policy',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[rev.to_string()])?;
       }
       tx.commit()?;
     }
     let protected=self.baseline_paths("SELECT path FROM ordinary_protected")?;
     let mut deferred_prefixes=left.guarded.union(&right.guarded).chain(protected.iter()).cloned().collect::<BTreeSet<_>>();
     let mut conflict_prefixes=BTreeSet::new();
     // On any platform, either root can resolve case variants to the same
     // physical object. Do not turn a case-only move into duplicate baselines
     // or an accidental deletion. Explicit case-renaming is a separate action.
     {
        let mut names=std::collections::BTreeMap::<String,String>::new();
        for path in left.files.iter().chain(left.dirs.iter()).chain(right.files.iter()).chain(right.dirs.iter()).chain(base_files.iter()).chain(base_dirs.iter()){
            let folded=path.to_lowercase();
            if let Some(old)=names.get(&folded){if old!=path{conflict_prefixes.insert(old.clone());conflict_prefixes.insert(path.clone());}}
            else{names.insert(folded,path.clone());}
        }
     }
     let mut reviewed_dirs=BTreeSet::new();
     let mut restore_dirs=BTreeSet::new();
     // A previously tracked directory missing on one side is a possible
     // subtree deletion. A new/modified/unselected/unknown descendant on the
     // other side turns it into a conflict; do not partially apply that delete.
     for dir in &base_dirs {
        if scope(dir)!=Scope::Include{continue}
        let (ls,rs)=(self.dir_state(Side::Local,dir),self.dir_state(Side::Remote,dir));
        let remaining=match(ls,rs){
           (DirState::Missing,DirState::Directory)=>Some((Side::Remote,&right)),
           (DirState::Directory,DirState::Missing)=>Some((Side::Local,&left)),
           _=>None
        };
        if let Some((side,tree))=remaining{
           let any_hidden=tree.guarded.iter().any(|p|covers(dir,p)||covers(p,dir)) ||
             base_files.iter().chain(base_dirs.iter()).any(|p|covers(dir,p)&&scope(p)!=Scope::Include) ||
             pending.iter().any(|p|covers(dir,p));
           let changed_files=tree.files.iter().filter(|p|covers(dir,p)).any(|p|{
              self.baseline(p).ok().flatten().is_none_or(|old|self.seen(side,p)!=Seen::File(old))
           });
           let changed_dirs=tree.dirs.iter().any(|p|p!=dir&&covers(dir,p)&&!base_dirs.contains(p));
           if self.review.active()&&side==Side::Remote {
              if guarded(&deferred_prefixes,dir)||guarded(&conflict_prefixes,dir){continue;}
              let children=tree.files.iter().chain(tree.dirs.iter()).filter(|p|*p!=dir&&covers(dir,p)).count();
              let path=self.path(Side::Remote,dir,false)?;
              let facts=(revision,model::file_key(&path,&fs::symlink_metadata(&path)?),crate::sync_decision::modified(&path));
              let blocked=if any_hidden {"outside-scope"} else if changed_files||changed_dirs {"changed"}
                else if children!=0 {"nonempty"} else {""};
              match self.review.missing(dir,&facts,false,children,blocked,deletes.remote)? {
                crate::sync_decision::MissingChoice::Hold=>{deferred_prefixes.insert(dir.clone());}
                crate::sync_decision::MissingChoice::Restore=>{restore_dirs.insert(dir.clone());}
                crate::sync_decision::MissingChoice::Remove=>{reviewed_dirs.insert(dir.clone());}
              }
              continue;
           }
           if any_hidden||changed_files||changed_dirs{conflict_prefixes.insert(dir.clone());}
           else if (side==Side::Local&&!deletes.local)||(side==Side::Remote&&!deletes.remote){
              deferred_prefixes.insert(dir.clone());
              let tx=self.db.unchecked_transaction()?;
              {let mut ins=tx.prepare_cached("INSERT OR IGNORE INTO ordinary_protected VALUES(?1)")?;for p in base_files.iter().chain(base_dirs.iter()).filter(|p|covers(dir,p)){ins.execute([p])?;}}
              tx.commit()?;
           }
        }
     }
     let mut dirs=left.dirs.union(&right.dirs).chain(base_dirs.iter()).cloned().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
     dirs.sort_by_key(|p|p.matches('/').count());
     // New directory structures before the file phases. Never create through
     // an unknown or excluded parent, or replace a file with a directory.
     let mut dirs_to_record=Vec::<String>::new();
     for dir in &dirs{
       if scope(dir)!=Scope::Include||guarded(&deferred_prefixes,dir)||guarded(&conflict_prefixes,dir){continue}
       let ls=self.dir_state(Side::Local,dir);let rs=self.dir_state(Side::Remote,dir);
       if matches!(ls,DirState::File|DirState::Unknown)||matches!(rs,DirState::File|DirState::Unknown){conflict_prefixes.insert(dir.clone());continue}
       if !base_dirs.contains(dir)||restore_dirs.contains(dir){
         let missing=match(ls,rs){(DirState::Directory,DirState::Missing)=>Some(Side::Remote),(DirState::Missing,DirState::Directory)=>Some(Side::Local),_=>None};
         if let Some(side)=missing{
           let dest=self.path(side,dir,true)?;
           match fs::create_dir(&dest){Ok(())=>{model::sync_dir(dest.parent().unwrap())?;report.dirs_created+=1;let act=if side==Side::Remote{"uploaded"}else{"downloaded"};report.activities.push((dir.clone(),act,crate::sync_protocol::ItemKind::Dir,0));},
              Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{conflict_prefixes.insert(dir.clone());continue},Err(e)=>return Err(e.into())}
         }
       }
       if !base_dirs.contains(dir)&&self.dir_state(Side::Local,dir)==DirState::Directory&&self.dir_state(Side::Remote,dir)==DirState::Directory{
          dirs_to_record.push(dir.clone());
       }
     }
     if !dirs_to_record.is_empty(){
       let tx=self.db.unchecked_transaction()?;
       {let mut ins=tx.prepare_cached("INSERT OR IGNORE INTO baseline_dirs VALUES(?1)")?;for dir in &dirs_to_record{ins.execute([dir])?;}}
       tx.commit()?;
     }
     let mut files=left.files.union(&right.files).chain(base_files.iter()).chain(pending.iter()).cloned().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>();
     files.sort_by_key(|p|base_files.contains(p)); // new paths before missing old ones
     for file in files{
        if scope(&file)!=Scope::Include||guarded(&deferred_prefixes,&file){report.deferred+=1;continue}
        if guarded(&conflict_prefixes,&file){continue}
        match self.sync_scoped_path(&file,true,revision,deletes,&|p|scope(p)==Scope::Include)?{
           Plan::Copy{from,content,..}=>{report.files_applied+=1;let act=if from==Side::Local{"uploaded"}else{"downloaded"};report.activities.push((file,act,crate::sync_protocol::ItemKind::File,content.size));},
           Plan::Delete{expected,..}=>{report.files_applied+=1;report.activities.push((file,"removed",crate::sync_protocol::ItemKind::File,expected.size));},
           Plan::Conflict=>{conflict_prefixes.insert(file);},
           Plan::Deferred=>{report.deferred+=1;deferred_prefixes.insert(file);},
           Plan::Adopt(_)=>{}
        }
     }
     // Last, remove only actual empty known directories. The final remove_dir
     // is atomic wrt a concurrent unknown child insertion; never recursive.
     dirs.sort_by_key(|p|std::cmp::Reverse(p.matches('/').count()));
     let mut dirs_to_delete=Vec::<String>::new();
     for dir in dirs{
       if scope(&dir)!=Scope::Include||guarded(&deferred_prefixes,&dir)||guarded(&conflict_prefixes,&dir)||
          deferred_prefixes.iter().chain(conflict_prefixes.iter()).any(|p|covers(&dir,p)){continue}
       let ls=self.dir_state(Side::Local,&dir);let rs=self.dir_state(Side::Remote,&dir);
       let remove=if base_dirs.contains(&dir){match(ls,rs){(DirState::Missing,DirState::Directory)if (if self.review.active(){reviewed_dirs.contains(&dir)}else{deletes.remote})=>Some(Side::Remote),(DirState::Directory,DirState::Missing)if deletes.local=>Some(Side::Local),_=>None}}else{None};
       if let Some(side)=remove{
         self.verify_roots()?;let path=self.path(side,&dir,false)?;
         match fs::remove_dir(&path){
            Ok(())=>{model::sync_dir(path.parent().unwrap())?;report.dirs_removed+=1;report.activities.push((dir.clone(),"removed",crate::sync_protocol::ItemKind::Dir,0));},
            Err(e)if e.kind()==io::ErrorKind::DirectoryNotEmpty=>{conflict_prefixes.insert(dir.clone());continue},
            Err(e)if e.kind()==io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into())
         }
       }
       if base_dirs.contains(&dir)&&self.dir_state(Side::Local,&dir)==DirState::Missing&&self.dir_state(Side::Remote,&dir)==DirState::Missing{
          dirs_to_delete.push(dir);
       }
     }
     if !dirs_to_delete.is_empty(){
       let tx=self.db.unchecked_transaction()?;
       {let mut del=tx.prepare_cached("DELETE FROM baseline_dirs WHERE path=?1")?;for dir in &dirs_to_delete{del.execute([dir])?;}}
       tx.commit()?;
     }
     report.conflicts=conflict_prefixes.len();Ok(report)
   }
 }
 #[cfg(test)]mod tests{
 use super::*;
 #[test]fn case_aliases_across_real_roots_are_conflicts_not_deletions(){
   let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let s=t.path().join("state");
   fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
   fs::write(l.join("Case.txt"),b"left distinct content").unwrap();fs::write(r.join("case.txt"),b"right distinct content").unwrap();
   let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();
   let report=pair.sync_tree(&|_|Scope::Include,1,&DeletePolicy{local:true,remote:true}).unwrap();
   assert!(report.conflicts>=2);assert_eq!(fs::read(l.join("Case.txt")).unwrap(),b"left distinct content");
   assert_eq!(fs::read(r.join("case.txt")).unwrap(),b"right distinct content");
   assert!(pair.baseline("Case.txt").unwrap().is_none());assert!(pair.baseline("case.txt").unwrap().is_none());
 }
 #[test]fn case_only_rename_preserves_both_copies_and_baseline_across_passes(){
   let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let s=t.path().join("state");
   fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
   fs::write(l.join("Report.txt"),b"report bytes").unwrap();
   let both=DeletePolicy{local:true,remote:true};let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();
   pair.sync_tree(&|_|Scope::Include,1,&both).unwrap();
   assert_eq!(fs::read(r.join("Report.txt")).unwrap(),b"report bytes");
   let base=pair.baseline("Report.txt").unwrap();assert!(base.is_some());drop(pair);
   fs::rename(l.join("Report.txt"),l.join("report.txt")).unwrap();
   for _ in 0..2{
     let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();
     let report=pair.sync_tree(&|_|Scope::Include,1,&both).unwrap();
     assert!(report.conflicts>=2,"{report:?}");assert_eq!(report.files_applied,0);
     assert_eq!(fs::read(r.join("Report.txt")).unwrap(),b"report bytes");
     assert_eq!(fs::read(l.join("report.txt")).unwrap(),b"report bytes");
     assert_eq!(pair.baseline("Report.txt").unwrap(),base);assert!(pair.baseline("report.txt").unwrap().is_none());
   }
 }
 #[test]fn actual_tree_folder_rename_cross_move_empty_dir_and_unknown_subtree_conflict(){
   let t=tempfile::tempdir().unwrap();let l=t.path().join("L");let r=t.path().join("R");let s=t.path().join("index");
   fs::create_dir(&l).unwrap();fs::create_dir(&r).unwrap();
   let both=DeletePolicy{local:true,remote:true};let scope=|p:&str|if p.contains("private"){Scope::Exclude}else{Scope::Include};
   fs::create_dir_all(l.join("old/sub")).unwrap();fs::write(l.join("old/sub/file"),b"moved content").unwrap();
   fs::create_dir(l.join("empty")).unwrap();let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();
   let first=pair.sync_tree(&scope,1,&both).unwrap();assert!(first.dirs_created>=3);assert_eq!(fs::read(r.join("old/sub/file")).unwrap(),b"moved content");assert!(r.join("empty").is_dir());
   drop(pair);fs::rename(l.join("old"),l.join("renamed")).unwrap();fs::remove_dir(l.join("empty")).unwrap();
   let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();pair.sync_tree(&scope,1,&both).unwrap();
   assert_eq!(fs::read(r.join("renamed/sub/file")).unwrap(),b"moved content");assert!(!r.join("old").exists());assert!(!r.join("empty").exists());
   fs::create_dir_all(r.join("other")).unwrap();fs::rename(r.join("renamed/sub/file"),r.join("other/file")).unwrap();pair.sync_tree(&scope,1,&both).unwrap();
   assert_eq!(fs::read(l.join("other/file")).unwrap(),b"moved content");assert!(!l.join("renamed/sub/file").exists());
   // Delete a previously synchronized subtree on L while R introduces
   // an ordinary new child and an excluded private file. Do not recurse.
   fs::create_dir(l.join("victim")).unwrap();fs::write(l.join("victim/a"),b"old protected").unwrap();pair.sync_tree(&scope,1,&both).unwrap();
   fs::remove_file(l.join("victim/a")).unwrap();fs::remove_dir(l.join("victim")).unwrap();
   fs::write(r.join("victim/new"),b"external new").unwrap();fs::write(r.join("victim/private"),b"excluded private").unwrap();
   let result=pair.sync_tree(&scope,1,&both).unwrap();assert!(result.conflicts>0);
   assert_eq!(fs::read(r.join("victim/a")).unwrap(),b"old protected");
   assert_eq!(fs::read(r.join("victim/new")).unwrap(),b"external new");
   assert_eq!(fs::read(r.join("victim/private")).unwrap(),b"excluded private");assert!(!l.join("victim").exists());
   drop(pair);let mut pair=LocalPair::open(&l,&r,&s,1024*1024).unwrap();let result=pair.sync_tree(&scope,1,&both).unwrap();assert!(result.conflicts>0);assert_eq!(fs::read(r.join("victim/new")).unwrap(),b"external new");
 }
 }
}


/// Explicit ordinary-visible Local mode. Existing direct profiles never call
/// this entry point or reuse their index.
pub struct OrdinaryLocalOptions{
 pub root:PathBuf,pub peer:PathBuf,pub state:PathBuf,pub initialize:bool,
 pub delete_local:bool,pub delete_remote:bool,pub once:bool,pub interval:u64,
 pub policy_revision:u64,pub include:Vec<String>,pub max_file_bytes:u64,
}
impl LocalPair{
 fn bind_visible_selection(&mut self,selection:&crate::allow_roots::Selection,revision:u64)->Result<()>{
   ensure!(revision>0,"selection policy revision must be positive");
   let encoded=serde_json::to_string(selection)?;
   let tx=self.db.transaction()?;
   let old:Option<String>=tx.query_row("SELECT value FROM meta WHERE key='selection_revision'",[],|r|r.get(0)).optional()?;
   let old_definition:Option<String>=tx.query_row("SELECT value FROM meta WHERE key='selection_definition'",[],|r|r.get(0)).optional()?;
   if let Some(n)=old{
      let n=n.parse::<u64>()?;ensure!(revision>=n,"selection policy cannot roll back");
      if revision==n{ensure!(old_definition.as_deref()==Some(encoded.as_str()),"selection changed; use a new policy revision");}
   }else{ensure!(old_definition.is_none(),"incomplete selection policy");}
   tx.execute("INSERT INTO meta VALUES('selection_revision',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[revision.to_string()])?;
   tx.execute("INSERT INTO meta VALUES('selection_definition',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[encoded])?;tx.commit()?;Ok(())
 }
 fn output_once(&mut self,selection:&crate::allow_roots::Selection,revision:u64,deletes:&DeletePolicy)->Result<()>{
    crate::sync_protocol::emit_sync_start();
    self.source_deferred.set(false);
    let scope=|p:&str|selection.classify(p,false).unwrap_or(crate::allow_roots::Scope::Exclude);
    let report=self.sync_tree(&scope,revision,deletes)?;
    let (files,bytes):(u64,u64)=self.db.query_row("SELECT COUNT(*),COALESCE(SUM(size),0) FROM baseline",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    for (path,action,kind,size) in &report.activities {
       crate::sync_protocol::emit_activity(path,action,*kind,*size,now);
    }
    let extra=serde_json::json!({"ordinary_mode":"visible-local","files_applied":report.files_applied,"directories_created":report.dirs_created,"directories_removed":report.dirs_removed,"ordinary_conflicts":report.conflicts,"ordinary_deferred":report.deferred});
    self.review.summary(files,bytes,Some(&extra));
    ensure!(report.conflicts==0,"ordinary synchronization has unresolved conflicts; both versions preserved");
    if self.source_deferred.get(){crate::sync_protocol::emit_sync_deferred();}
    else{crate::sync_protocol::emit_sync_ok();}
    Ok(())
 }
}
pub fn run_ordinary_local(options:OrdinaryLocalOptions)->Result<()>{
 use crate::transfer::{Capabilities,Method};
 Capabilities{files:false,upload:Method::ObjectCopy,download:Method::ObjectCopy}.publish();
 use crate::allow_roots::Selection;
 ensure!(options.interval>0&&options.interval<=3600&&options.max_file_bytes>0,"invalid ordinary local sync limits");
 let index=options.state.join("ordinary-pair.sqlite");
 if options.initialize{ensure!(!index.exists(),"ordinary pair already initialized; use existing mode without --initialize");}
 else{ensure!(index.is_file(),"ordinary pair state missing; explicitly initialize a new independent state directory");}
 let selection=if options.include.is_empty(){Selection::All}else{Selection::Only(options.include).checked().map_err(|_|anyhow::anyhow!("invalid selected ordinary roots"))?};
 let deletes=DeletePolicy{local:options.delete_local,remote:options.delete_remote};
 let mut pair=LocalPair::open(&options.root,&options.peer,&options.state,options.max_file_bytes)?;
 pair.bind_visible_selection(&selection,options.policy_revision)?;
 let controls=crate::sync_runtime::ControlFiles::new(&pair.state);
 let (tx,mut rx)=crate::observer::wake_channel();
 let left_observer=if !options.once{
    let sig=tx.clone();
    match crate::observer::Observer::start(&pair.left,move||{let _=sig.try_send(());}){
       Ok(o)=>Some(o),
       Err(e)=>{eprintln!("Ordinary local left watcher unavailable ({e:#}); using interval polling");None}
    }
 }else{None};
 let right_observer=if !options.once{
    let sig=tx.clone();
    match crate::observer::Observer::start(&pair.right,move||{let _=sig.try_send(());}){
       Ok(o)=>Some(o),
       Err(e)=>{eprintln!("Ordinary local right watcher unavailable ({e:#}); using interval polling");None}
    }
 }else{None};
 let mut paused=false;
 loop{
    pair.verify_roots()?;
    if controls.take_stop()?{return Ok(())}
    let active=controls.pause_active()?;
    if active!=pair.paused()?{pair.set_paused(active)?;}
    if active!=paused{crate::sync_protocol::emit_sync_paused(active);paused=active;}
    if paused&&options.once{return Ok(())}
    if !paused{
       if !options.once{controls.take_sync(paused)?;pair.review.begin(&pair.left,&pair.state,left_observer.as_ref());}
       rx.clear();
       if let Some(o)=&left_observer{let _=o.take(false);}
       if let Some(o)=&right_observer{let _=o.take(false);}
       let result=pair.output_once(&selection,options.policy_revision,&deletes);
       if options.once{return result}
       if let Err(e)=result{crate::sync_protocol::emit_sync_error(&format!("{e:#}"));}
       rx.clear();
       if let Some(o)=&left_observer{let _=o.take(false);}
       if let Some(o)=&right_observer{let _=o.take(false);}
    }
    let until=std::time::Instant::now()+std::time::Duration::from_secs(options.interval);
    while std::time::Instant::now()<until&&!controls.stop_pending()?&&(paused||(!pair.review.requested()&&!controls.sync_pending()?)){
       if controls.pause_active()?!=paused{break}
       if rx.wait(std::time::Duration::from_millis(250)){
             rx.clear();
             if paused{continue}
             rx.debounce(
                crate::observer::LOCAL_DEBOUNCE,
                crate::observer::LOCAL_DEBOUNCE_MAX,
                || controls.stop_pending().unwrap_or(true)
                    || controls.pause_active().unwrap_or(true)!=paused
                    || controls.sync_pending().unwrap_or(false),
             );
             break;
       }
    }
 }
}

#[cfg(test)]
mod ordinary_local_pause_exit_api_tests {
    use super::*;
    use std::time::{Duration,Instant};

    #[test]
    fn visible_local_watch_pause_stop_reopen_preserves_both_ends_until_resume(){
        let t=tempfile::Builder::new().prefix("dot-cs-local-pause-exit-").tempdir().unwrap();
        let left=t.path().join("left");let right=t.path().join("right");let state=t.path().join("index");
        fs::create_dir(&left).unwrap();fs::create_dir(&right).unwrap();
        fs::write(left.join("a.txt"),b"left baseline").unwrap();
        fs::write(right.join("b.txt"),b"right baseline").unwrap();
        let options=|initialize,once|OrdinaryLocalOptions{
            root:left.clone(),peer:right.clone(),state:state.clone(),initialize,
            delete_local:false,delete_remote:false,once,interval:1,policy_revision:1,
            include:vec![],max_file_bytes:1024*1024,
        };
        run_ordinary_local(options(true,true)).unwrap();
        assert_eq!(fs::read(right.join("a.txt")).unwrap(),b"left baseline");
        assert_eq!(fs::read(left.join("b.txt")).unwrap(),b"right baseline");
        let index=state.join("ordinary-pair.sqlite");
        let index_key=crate::model::file_key(&index,&fs::metadata(&index).unwrap());
        assert!(!index_key.is_empty());
        let baseline=||{
            let db=Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let mut q=db.prepare("SELECT path,digest,size FROM baseline ORDER BY path").unwrap();
            let rows=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,i64>(2)?))).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let before=baseline();assert_eq!(before.len(),2);
        let pause=state.join("pause.request");let stop=state.join("stop.request");
        fs::write(&pause,b"0\n").unwrap();
        // Test supervisor only touches this case's files and normal stop marker.
        // Always signal normal stop, including on assertion failure.
        let l=left.clone();let r=right.clone();let i=index.clone();let stop_request=stop.clone();
        let supervisor=std::thread::spawn(move||{
            let observed=std::panic::catch_unwind(||{
                let deadline=Instant::now()+Duration::from_secs(5);
                loop{
                    let paused=Connection::open_with_flags(&i,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()
                        .and_then(|db|db.query_row("SELECT value FROM meta WHERE key='paused'",[],|row|row.get::<_,String>(0)).ok());
                    if paused.as_deref()==Some("1"){break;}
                    assert!(Instant::now()<deadline,"watch did not record real paused state");
                    std::thread::sleep(Duration::from_millis(50));
                }
                // Independent changes at both ordinary ends during actual paused watch.
                fs::write(l.join("a.txt"),b"left paused edit").unwrap();
                fs::write(r.join("b.txt"),b"right paused edit").unwrap();
                std::thread::sleep(Duration::from_millis(1250)); // exceeds the one-second watch interval
                assert_eq!(fs::read(r.join("a.txt")).unwrap(),b"left baseline");
                assert_eq!(fs::read(l.join("b.txt")).unwrap(),b"right baseline");
            });
            fs::write(&stop_request,b"stop").unwrap();
            if let Err(failure)=observed{std::panic::resume_unwind(failure);}
        });
        // Real visible-local watch entry, no child process or external service.
        let stopped=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||run_ordinary_local(options(false,false))));
        supervisor.join().unwrap();stopped.unwrap().unwrap();
        assert!(!stop.exists(),"ordinary watch must consume its actual stop request");
        assert_eq!(fs::read(&pause).unwrap(),b"0\n");
        assert_eq!(baseline(),before);
        assert_eq!(fs::read(left.join("a.txt")).unwrap(),b"left paused edit");
        assert_eq!(fs::read(right.join("b.txt")).unwrap(),b"right paused edit");
        // Both sides change again during actual stopped interval; reuse the same index.
        fs::write(left.join("a.txt"),b"left stopped edit").unwrap();
        fs::write(right.join("b.txt"),b"right stopped edit").unwrap();
        fs::write(left.join("new-left.txt"),b"left stopped new file").unwrap();
        fs::write(right.join("new-right.txt"),b"right stopped new file").unwrap();
        // Real normal entry in paused once mode must retain pause and perform no copy.
        run_ordinary_local(options(false,true)).unwrap();
        assert_eq!(fs::read(&pause).unwrap(),b"0\n");assert_eq!(baseline(),before);
        assert_eq!(fs::read(right.join("a.txt")).unwrap(),b"left baseline");
        assert_eq!(fs::read(left.join("b.txt")).unwrap(),b"right baseline");
        assert!(!right.join("new-left.txt").exists());assert!(!left.join("new-right.txt").exists());
        assert_eq!(crate::model::file_key(&index,&fs::metadata(&index).unwrap()),index_key);
        // Explicit resume owns removal of the fixture pause marker.
        fs::remove_file(&pause).unwrap();
        run_ordinary_local(options(false,true)).unwrap();
        for (name,expected) in [
            ("a.txt",&b"left stopped edit"[..]),("b.txt",&b"right stopped edit"[..]),
            ("new-left.txt",&b"left stopped new file"[..]),("new-right.txt",&b"right stopped new file"[..])
        ]{
            assert_eq!(fs::read(left.join(name)).unwrap(),expected);
            assert_eq!(fs::read(right.join(name)).unwrap(),expected);
        }
        let after=baseline();assert_eq!(after.len(),4);
        assert_eq!(crate::model::file_key(&index,&fs::metadata(&index).unwrap()),index_key);
        let db=Connection::open_with_flags(&index,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let pending:i64=db.query_row("SELECT COUNT(*) FROM pending",[],|r|r.get(0)).unwrap();assert_eq!(pending,0);
        let history:Vec<Vec<u8>>=fs::read_dir(state.join("history")).unwrap().map(|e|fs::read(e.unwrap().path()).unwrap()).collect();
        assert!(history.contains(&b"left baseline".to_vec())&&history.contains(&b"right baseline".to_vec()));
        drop(db);
        // A further ordinary reopen is idempotent, with no replacement history.
        run_ordinary_local(options(false,true)).unwrap();assert_eq!(baseline(),after);
        assert_eq!(fs::read_dir(state.join("history")).unwrap().count(),history.len());
    }
}
