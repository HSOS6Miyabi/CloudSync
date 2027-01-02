// Detached private SQLite journal contract. Not registered or called by
// Direct::open_preflight. No production initializer, FS operations or provider.
// Requires actual owner/version exclusion, ordinary-sync shield and typed
// held-rename adapter integration before activation. It cannot prove a physical
// rename durable merely because a SQLite transaction committed.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction,TransactionBehavior};
use serde::{Serialize,Deserialize};

const SCHEMA:&str="
CREATE TABLE direct_recycle_v1(
 operation TEXT PRIMARY KEY,
 original TEXT NOT NULL UNIQUE,
 immutable TEXT NOT NULL,
 phase INTEGER NOT NULL CHECK(phase BETWEEN 1 AND 4),
 retain_consent TEXT NOT NULL UNIQUE,
 restore_consent TEXT UNIQUE,
 CHECK((phase IN (1,2) AND restore_consent IS NULL) OR
       (phase IN (3,4) AND restore_consent IS NOT NULL))
) WITHOUT ROWID;";
const RETAIN_ARMED:i64=1;
const RETAINED:i64=2;
const RESTORE_ARMED:i64=3;
const RESTORED_REMOTE_PENDING_LOCAL:i64=4;

#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Baseline { shard:i64,entry:String,stamp:String,physical:String }
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Immutable{
 workspace:String,destination:String,operation:String,original:String,
 // Exact prior Direct row, full content identity, held file ACL, pinned parent
 // chain identities and same volume. Parent chains are ordered full FileIDs.
 baseline:Baseline, size:u64,digest:String,acl:String,
 live_parents:Vec<String>,tomb_parents:Vec<String>,
}
fn hex(s:&str,n:usize)->bool{
 s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
}
fn full_id(s:&str)->bool{
 s.split_once(':').is_some_and(|(a,b)|hex(a,16)&&hex(b,32)&&b.bytes().any(|v|v!=b'0'))
}
impl Immutable{
 fn validate(&self)->Result<()>{
  ensure!(hex(&self.workspace,32)&&hex(&self.destination,64)&&hex(&self.operation,32)
    &&cloudsync_base::model::valid_path(&self.original)&&hex(&self.digest,64)
    &&full_id(&self.baseline.physical)&&hex(&self.acl,64),
    "invalid immutable recycle record");
  ensure!(self.baseline.shard==cloudsync_base::model::prefix(&self.original) as i64&&!self.baseline.entry.is_empty()&&
    !self.baseline.stamp.is_empty()&&self.baseline.entry.len()<=1024*1024&&self.baseline.stamp.len()<=64*1024,
    "invalid Direct baseline");
  let entry:cloudsync_base::model::Entry=serde_json::from_str(&self.baseline.entry)?;
  let stamp:crate::remote_store::Stat=serde_json::from_str(&self.baseline.stamp)?;
  ensure!(entry.valid()&&entry.kind=="file"&&entry.size==self.size&&entry.hash==self.digest
    &&entry.file_key.is_empty()&&stamp.file&&stamp.size==self.size,"baseline content/stamp mismatch");
  for chain in [&self.live_parents,&self.tomb_parents]{
   ensure!(!chain.is_empty()&&chain.len()<=160&&chain.iter().all(|id|full_id(id)),"missing/invalid parent identity");
   ensure!(chain.last().unwrap().split_once(':').unwrap().0==self.baseline.physical.split_once(':').unwrap().0,
     "cross-volume parent");
  }
  Ok(())
 }
 fn encoded(&self)->Result<String>{self.validate()?;Ok(serde_json::to_string(self)?)}
}
#[derive(Debug,Clone,PartialEq,Eq)]
struct State{phase:i64,retain_consent:String,restore_consent:Option<String>}
fn require_db(c:&Connection)->Result<()>{
 let shadow:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE lower(name) IN ('meta','direct_recycle_v1','direct_files','direct_delete_identity','direct_dirty','client_pending','direct_protected_missing'))",[],|r|r.get(0))?;
 ensure!(!shadow,"temporary schema shadows recycle authority");
 let sync:i64=c.query_row("PRAGMA main.synchronous",[],|r|r.get(0))?;
 let wal:String=c.query_row("PRAGMA main.journal_mode",[],|r|r.get(0))?;
 ensure!(sync>=2&&wal.eq_ignore_ascii_case("wal"),"recycle journal requires FULL WAL");
 // Actual explicit schema must already be present. No auto creation.
 let sql:Option<String>=c.query_row("SELECT sql FROM main.sqlite_schema WHERE type='table' AND name='direct_recycle_v1'",[],|r|r.get(0)).optional()?;
 ensure!(sql.as_deref().is_some_and(|s|s.trim().trim_end_matches(';')==SCHEMA.trim().trim_end_matches(';')),
   "recycle schema unknown or absent");
 Ok(())
}
fn require_owner(t:&Transaction<'_>,r:&Immutable)->Result<()>{
 let marker:Option<String>=t.query_row("SELECT value FROM main.meta WHERE key='direct_recycle_required_v1'",[],|x|x.get(0)).optional()?;
 ensure!(marker.as_deref()==Some("1"),"required recycle capability marker unavailable");
 for (key,expected) in [("epoch",r.workspace.as_str()),("direct_destination",r.destination.as_str())]{
  let value:Option<String>=t.query_row("SELECT value FROM main.meta WHERE key=?1",[key],|x|x.get(0)).optional()?;
  ensure!(value.as_deref()==Some(expected),"recycle owner binding changed");
 }
 Ok(())
}
fn baseline(t:&Transaction<'_>,path:&str)->Result<Option<Baseline>>{
 let row:Option<(i64,String,String)>=t.query_row("SELECT shard,entry,stamp FROM main.direct_files WHERE path=?1",[path],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?))).optional()?;
 let phy:Option<String>=t.query_row("SELECT physical FROM main.direct_delete_identity WHERE path=?1",[path],|x|x.get(0)).optional()?;
 match(row,phy){
  (Some((shard,entry,stamp)),Some(physical))=>Ok(Some(Baseline{shard,entry,stamp,physical})),
  (None,None)=>Ok(None),
  _=>anyhow::bail!("partial Direct baseline identity"),
 }
}
fn require_uncontested(t:&Transaction<'_>,path:&str)->Result<()>{
 let held:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM main.client_pending WHERE path=?1) OR EXISTS(SELECT 1 FROM main.direct_protected_missing WHERE path=?1)",[path],|r|r.get(0))?;
 ensure!(!held,"existing pending or protected Direct path");
 Ok(())
}
fn fresh_consent(t:&Transaction<'_>,nonce:&str)->Result<()>{
 ensure!(hex(nonce,32),"invalid consent nonce");
 let exists:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_recycle_v1 WHERE retain_consent=?1 OR restore_consent=?1)",[nonce],|r|r.get(0))?;
 ensure!(!exists,"consent already used");
 Ok(())
}
fn state(t:&Transaction<'_>,r:&Immutable)->Result<State>{
 let(row_path,encoded,phase,retain_consent,restore_consent):(String,String,i64,String,Option<String>)=t.query_row(
  "SELECT original,immutable,phase,retain_consent,restore_consent FROM main.direct_recycle_v1 WHERE operation=?1",
  [&r.operation],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?,x.get(3)?,x.get(4)?)))?;
 ensure!(row_path==r.original&&encoded==r.encoded()?&&hex(&retain_consent,32)&&
    (match phase{RETAIN_ARMED|RETAINED=>restore_consent.is_none(),RESTORE_ARMED|RESTORED_REMOTE_PENDING_LOCAL=>restore_consent.as_ref().is_some_and(|v|hex(v,32)&&v!=&retain_consent),_=>false}),
    "invalid/already changed immutable journal state");
 Ok(State{phase,retain_consent,restore_consent})
}
fn transaction(c:&mut Connection)->Result<Transaction<'_>>{
 require_db(c)?;
 Ok(c.transaction_with_behavior(TransactionBehavior::Immediate)?)
}
fn arm_retain(c:&mut Connection,r:&Immutable,nonce:&str)->Result<()>{
 let encoded=r.encoded()?;
 let t=transaction(c)?;require_owner(&t,r)?;require_uncontested(&t,&r.original)?;fresh_consent(&t,nonce)?;
 ensure!(baseline(&t,&r.original)?.as_ref()==Some(&r.baseline),"prior exact baseline changed");
 t.execute("INSERT INTO main.direct_recycle_v1(operation,original,immutable,phase,retain_consent,restore_consent) VALUES(?1,?2,?3,1,?4,NULL)",
  params![r.operation,r.original,encoded,nonce])?;
 t.commit()?;Ok(())
}
// This receipt shape is private. Wire integration must construct it ONLY from
// the live same-handle adapter while file+both ancestor chains are retained.
// Test mock construction is not proof of physical success.
struct LiveRenameReceipt<'a>{record:&'a Immutable,nonce:&'a str,phase:i64,post_same_witness:bool}
fn receipt_exact(p:&LiveRenameReceipt<'_>,r:&Immutable,nonce:&str,phase:i64)->Result<()>{
 ensure!(p.record==r&&p.nonce==nonce&&p.phase==phase&&p.post_same_witness,"unconfirmed rename receipt");
 Ok(())
}
fn complete_retain(c:&mut Connection,r:&Immutable,nonce:&str,p:&LiveRenameReceipt<'_>)->Result<()>{
 receipt_exact(p,r,nonce,RETAIN_ARMED)?;
 let t=transaction(c)?;require_owner(&t,r)?;require_uncontested(&t,&r.original)?;
 let observed=state(&t,r)?;
 ensure!(observed.phase==RETAIN_ARMED&&observed.retain_consent==nonce,"retain not armed exactly");
 ensure!(baseline(&t,&r.original)?.as_ref()==Some(&r.baseline),"prior exact baseline changed");
 ensure!(t.execute("DELETE FROM main.direct_files WHERE path=?1",[&r.original])?==1,"expected baseline removal missing");
 ensure!(t.execute("DELETE FROM main.direct_delete_identity WHERE path=?1",[&r.original])?==1,"expected identity removal missing");
 t.execute("INSERT OR IGNORE INTO main.direct_dirty VALUES(?1)",[r.baseline.shard])?;
 ensure!(t.execute("UPDATE main.direct_recycle_v1 SET phase=2 WHERE operation=?1 AND phase=1 AND retain_consent=?2",params![r.operation,nonce])?==1,"retain phase changed");
 t.commit()?;Ok(())
}
fn arm_restore(c:&mut Connection,r:&Immutable,nonce:&str)->Result<()>{
 let t=transaction(c)?;require_owner(&t,r)?;require_uncontested(&t,&r.original)?;fresh_consent(&t,nonce)?;
 ensure!(state(&t,r)?.phase==RETAINED&&baseline(&t,&r.original)?.is_none(),"restore state occupied or not retained");
 ensure!(t.execute("UPDATE main.direct_recycle_v1 SET phase=3,restore_consent=?2 WHERE operation=?1 AND phase=2 AND restore_consent IS NULL",params![r.operation,nonce])?==1,"restore phase changed");
 t.commit()?;Ok(())
}
fn complete_restore_remote(c:&mut Connection,r:&Immutable,nonce:&str,p:&LiveRenameReceipt<'_>)->Result<()>{
 receipt_exact(p,r,nonce,RESTORE_ARMED)?;
 let t=transaction(c)?;require_owner(&t,r)?;require_uncontested(&t,&r.original)?;
 let observed=state(&t,r)?;
 ensure!(observed.phase==RESTORE_ARMED&&observed.restore_consent.as_deref()==Some(nonce)&&
   baseline(&t,&r.original)?.is_none(),"restore not armed exactly or baseline occupied");
 // Direct is one-way. Do not add a live baseline or clear shield until
 // local counterpart is independently aligned, explicit consent and actual
 // ordinary-sync exclusion are implemented. This is not completed restore.
 ensure!(t.execute("UPDATE main.direct_recycle_v1 SET phase=4 WHERE operation=?1 AND phase=3 AND restore_consent=?2",params![r.operation,nonce])?==1,"restore phase changed");
 t.commit()?;Ok(())
}
#[derive(Debug,PartialEq,Eq)]
enum RestartStatus{ArmedHold,RetainedHold,RemoteRestoredPendingLocalHold}
fn restart_status(c:&mut Connection,r:&Immutable)->Result<RestartStatus>{
 let t=transaction(c)?;require_owner(&t,r)?;
 let s=state(&t,r)?;
 // Read-only classification. No reconciliation/mutation/automatic retries.
 Ok(match s.phase{RETAIN_ARMED|RESTORE_ARMED=>RestartStatus::ArmedHold,RETAINED=>RestartStatus::RetainedHold,
  RESTORED_REMOTE_PENDING_LOCAL=>RestartStatus::RemoteRestoredPendingLocalHold,_=>unreachable!()})
}

#[cfg(test)]
mod tests{
 use super::*;
 use std::{fs,path::Path};
 #[doc(hidden)] pub fn open(path:&Path)->Result<Connection>{
  let c=Connection::open(path)?;
  c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")?;
  Ok(c)
 }
 pub(super) fn activate_fixture(c:&Connection)->Result<()>{
  c.execute_batch(SCHEMA)?;
  c.execute("INSERT INTO main.meta VALUES('direct_recycle_required_v1','1')",[])?;
  Ok(())
 }
 pub(super) fn fixture(c:&Connection)->Result<Immutable>{
  // Test-owned exact Direct schema subset only; explicit test schema creation.
  c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
   CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;
   CREATE TABLE direct_delete_identity(path TEXT PRIMARY KEY,physical TEXT NOT NULL) WITHOUT ROWID;
   CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);
   CREATE TABLE client_pending(path TEXT PRIMARY KEY) WITHOUT ROWID;
   CREATE TABLE direct_protected_missing(path TEXT PRIMARY KEY) WITHOUT ROWID;")?;
  let digest="c".repeat(64);
  let physical=format!("{}:{}","0".repeat(16),"d".repeat(32));
  let entry=cloudsync_base::model::Entry{kind:"file".into(),size:3,hash:digest.clone(),..Default::default()};
  let stamp=crate::remote_store::Stat{file:true,size:3,modified:None};
  let base=Baseline{shard:cloudsync_base::model::prefix("file") as i64,entry:serde_json::to_string(&entry.wire())?,
   stamp:serde_json::to_string(&stamp)?,physical:physical.clone()};
  let r=Immutable{workspace:"a".repeat(32),destination:"b".repeat(64),operation:"e".repeat(32),original:"file".into(),
   baseline:base,size:3,digest,acl:"2".repeat(64),live_parents:vec![physical.clone()],tomb_parents:vec![physical]};
  for(key,value)in [("epoch",&r.workspace),("direct_destination",&r.destination)]{
   c.execute("INSERT INTO meta VALUES(?1,?2)",params![key,value])?;
  }
  c.execute("INSERT INTO direct_files VALUES(?1,?2,?3,?4)",params![r.original,r.baseline.shard,r.baseline.entry,r.baseline.stamp])?;
  c.execute("INSERT INTO direct_delete_identity VALUES(?1,?2)",params![r.original,r.baseline.physical])?;
  c.execute("INSERT INTO direct_files VALUES('neighbor',43,'sentinel','sentinel')",[])?;
  Ok(r)
 }
 #[test]
 fn direct_recycle_sqlite_default_absent_restart_armed_unknown()->Result<()>{
  let temp=tempfile::tempdir()?;let db=temp.path().join("index.db");let tomb=temp.path().join("synthetic-tombstone");
  fs::write(&tomb,b"owned fixture only")?;
  let mut c=open(&db)?;let r=fixture(&c)?;let nonce="f".repeat(32);
  assert!(arm_retain(&mut c,&r,&nonce).is_err());
  assert_eq!(c.query_row("SELECT COUNT(*) FROM main.sqlite_schema WHERE name='direct_recycle_v1'",[],|x|x.get::<_,i64>(0))?,0);
  activate_fixture(&c)?;arm_retain(&mut c,&r,&nonce)?;drop(c);
  let mut reopened=open(&db)?;
  assert_eq!(restart_status(&mut reopened,&r)?,RestartStatus::ArmedHold);
  assert!(arm_retain(&mut reopened,&r,&nonce).is_err());
  assert_eq!(reopened.query_row("SELECT COUNT(*) FROM main.direct_files",[],|x|x.get::<_,i64>(0))?,2);
  assert_eq!(fs::read(&tomb)?,b"owned fixture only"); // no actual move assumed
  Ok(())
 }
 #[test]
 fn direct_recycle_sqlite_exact_retain_restore_remote_pending_local()->Result<()>{
  let temp=tempfile::tempdir()?;let db=temp.path().join("index.db");
  let mut c=open(&db)?;let r=fixture(&c)?;activate_fixture(&c)?;
  let retain="f".repeat(32);let restore="1".repeat(32);
  arm_retain(&mut c,&r,&retain)?;
  let invalid=LiveRenameReceipt{record:&r,nonce:&retain,phase:RETAIN_ARMED,post_same_witness:false};
  assert!(complete_retain(&mut c,&r,&retain,&invalid).is_err());
  let yes=LiveRenameReceipt{record:&r,nonce:&retain,phase:RETAIN_ARMED,post_same_witness:true};
  complete_retain(&mut c,&r,&retain,&yes)?;
  assert_eq!(c.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='neighbor'",[],|x|x.get::<_,i64>(0))?,1);
  assert!(arm_restore(&mut c,&r,&retain).is_err());
  arm_restore(&mut c,&r,&restore)?;
  assert_eq!(restart_status(&mut c,&r)?,RestartStatus::ArmedHold);
  assert!(arm_restore(&mut c,&r,&restore).is_err());
  // Mock receipt only while same test operation is live; production must
  // never fabricate this after restart or from disk state.
  let yes=LiveRenameReceipt{record:&r,nonce:&restore,phase:RESTORE_ARMED,post_same_witness:true};
  complete_restore_remote(&mut c,&r,&restore,&yes)?;drop(c);
  let mut c=open(&db)?;
  assert_eq!(restart_status(&mut c,&r)?,RestartStatus::RemoteRestoredPendingLocalHold);
  assert_eq!(c.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='file'",[],|x|x.get::<_,i64>(0))?,0);
  Ok(())
 }
}
#[cfg(test)]
mod actual_held_sqlite_composition{
 use super::*;
 use super::super as a;
 use cloudsync_base::managed_local_security as security;
 use std::fs;
 fn ids(chain:&[a::DirectoryId])->Vec<String>{
  chain.iter().map(|d|format!("{:016x}:{}",d.volume,d.id.iter().map(|v|format!("{v:02x}")).collect::<String>())).collect()
 }
 struct Bridge<'a>{c:&'a mut Connection,record:&'a Immutable,expected:&'a a::Binding}
 impl Bridge<'_>{
  fn check(&self,i:&a::Intent)->Result<()>{
   let r=self.record;
   ensure!(&i.binding==self.expected&&i.binding.workspace==r.workspace&&i.binding.destination==r.destination
    &&i.binding.operation==r.operation&&i.binding.original==r.original&&i.witness.physical==r.baseline.physical
    &&i.witness.content.size==r.size&&i.witness.content.digest==r.digest&&i.witness.acl==r.acl
    &&ids(&i.binding.live_ancestors)==r.live_parents&&ids(&i.binding.tomb_ancestors)==r.tomb_parents,
    "fixture bridge intent mismatch");
   Ok(())
  }
 }
 impl a::ExactJournal for Bridge<'_>{
  fn arm(&mut self,i:&a::Intent)->Result<()>{
   self.check(i)?;
   match i.direction{a::Direction::Retain=>arm_retain(self.c,self.record,&i.consent_nonce),
    a::Direction::Restore=>arm_restore(self.c,self.record,&i.consent_nonce)}
  }
  fn complete(&mut self,i:&a::Intent,p:&a::Receipt)->Result<()>{
   self.check(i)?;
   ensure!(&p.intent==i&&p.same_physical==i.witness,"fixture held receipt mismatch");
   let phase=match i.direction{a::Direction::Retain=>RETAIN_ARMED,a::Direction::Restore=>RESTORE_ARMED};
   // Only from the live held adapter callback; never reconstruct after restart.
   let receipt=LiveRenameReceipt{record:self.record,nonce:&i.consent_nonce,phase,post_same_witness:true};
   match i.direction{a::Direction::Retain=>complete_retain(self.c,self.record,&i.consent_nonce,&receipt),
    a::Direction::Restore=>complete_restore_remote(self.c,self.record,&i.consent_nonce,&receipt)}
  }
 }
 #[test]
 #[ignore="requires independent owned private local NTFS fixture and exact selector"]
 fn direct_recycle_held_original_sqlite_composed_restore_pending_local()->Result<()>{
  let own=tempfile::tempdir()?.keep().canonicalize()?; // preserve on red for scoped owner cleanup
  let root=own.join("private");security::create_private(&root)?;let root=root.canonicalize()?;
  let files=root.join("files");security::create_private(&files)?;
  let db=own.join("fixture.db");let mut c=super::tests::open(&db)?;
  let mut r=super::tests::fixture(&c)?;super::tests::activate_fixture(&c)?;
  let mut dir=root.clone();
  for name in [".cloudsync-direct",r.workspace.as_str(),"recycle-v1",r.operation.as_str()]{
   dir=dir.join(name);security::create_private(&dir)?;
  }
  let live=files.join("file");let tomb=dir.join("object");let neighbor=files.join("neighbor");
  fs::write(&live,b"abc")?;fs::write(&neighbor,b"owned sentinel")?;
  let stamp=crate::remote_store::Store::Local(root.clone()).stat("files/file")?.context("fixture exact stat missing")?;
  let witness={let mut f=security::open_move_locked(&live,false)?;a::held_witness(&mut f,3)?};
  let live_ancestors={let(_,hs)=a::direct_local_path_lease(&root,"files/file")?.context("fixture live ancestors")?;a::chain_ids(&hs)?};
  let key=format!(".cloudsync-direct/{}/recycle-v1/{}/object",r.workspace,r.operation);
  let tomb_ancestors={let(_,hs)=a::direct_local_path_lease(&root,&key)?.context("fixture tomb ancestors")?;a::chain_ids(&hs)?};
  let binding=a::Binding{root,workspace:r.workspace.clone(),destination:r.destination.clone(),operation:r.operation.clone(),original:r.original.clone(),live_ancestors,tomb_ancestors};
  let entry=cloudsync_base::model::Entry{kind:"file".into(),size:3,hash:witness.content.digest.clone(),..Default::default()};
  r.baseline.entry=serde_json::to_string(&entry.wire())?;r.baseline.stamp=serde_json::to_string(&stamp)?;
  r.baseline.physical=witness.physical.clone();r.digest=witness.content.digest.clone();r.acl=witness.acl.clone();
  r.live_parents=ids(&binding.live_ancestors);r.tomb_parents=ids(&binding.tomb_ancestors);
  c.execute("UPDATE main.direct_files SET entry=?2,stamp=?3 WHERE path=?1",params![r.original,r.baseline.entry,r.baseline.stamp])?;
  c.execute("UPDATE main.direct_delete_identity SET physical=?2 WHERE path=?1",params![r.original,r.baseline.physical])?;
  let retain=a::Intent{binding:binding.clone(),direction:a::Direction::Retain,consent_nonce:"f".repeat(32),witness:witness.clone()};
  let receipt=a::HeldMove::prepare(retain)?.commit(&mut Bridge{c:&mut c,record:&r,expected:&binding})?;
  assert_eq!(receipt.same_physical,witness);a::absent(&live)?;assert_eq!(fs::read(&tomb)?,b"abc");
  assert_eq!(restart_status(&mut c,&r)?,RestartStatus::RetainedHold);
  let restore=a::Intent{binding:binding.clone(),direction:a::Direction::Restore,consent_nonce:"1".repeat(32),witness:witness.clone()};
  let receipt=a::HeldMove::prepare(restore)?.commit(&mut Bridge{c:&mut c,record:&r,expected:&binding})?;
  assert_eq!(receipt.same_physical,witness);a::absent(&tomb)?;assert_eq!(fs::read(&live)?,b"abc");
  assert_eq!(fs::read(&neighbor)?,b"owned sentinel");
  drop(c);let mut c=super::tests::open(&db)?;
  assert_eq!(restart_status(&mut c,&r)?,RestartStatus::RemoteRestoredPendingLocalHold);
  assert_eq!(c.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='file'",[],|x|x.get::<_,i64>(0))?,0);
  Ok(())
 }
  // Exact fault at live physical receipt callback after durable SQLite arm.
  struct LostCompletion<'a>{bridge:Bridge<'a>,observed:bool}
  impl a::ExactJournal for LostCompletion<'_>{
   fn arm(&mut self,i:&a::Intent)->Result<()>{a::ExactJournal::arm(&mut self.bridge,i)}
   fn complete(&mut self,i:&a::Intent,p:&a::Receipt)->Result<()>{
    self.bridge.check(i)?;
    ensure!(&p.intent==i&&p.same_physical==i.witness,"fixture exact lost receipt mismatch");
    self.observed=true;anyhow::bail!("synthetic lost completion after actual same-handle move")
   }
  }
  #[test]
  #[ignore="requires independent own NTFS fixture and exact selector; no Shell recycle bin"]
  fn direct_recycle_lost_physical_receipt_reopen_preserves_replacements_both_phases()->Result<()>{
   ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"explicit synthetic fixture scope required");
   let parent=std::env::temp_dir().canonicalize()?;
   security::private_dir(&parent)?;security::local_ntfs(&parent)?;
   for lost_restore in [false,true]{
  let own=tempfile::tempdir_in(&parent)?.keep().canonicalize()?; // preserve on red for scoped owner cleanup
  let root=own.join("private");security::create_private(&root)?;let root=root.canonicalize()?;
  let files=root.join("files");security::create_private(&files)?;
  let db=own.join("fixture.db");let mut c=super::tests::open(&db)?;
  let mut r=super::tests::fixture(&c)?;super::tests::activate_fixture(&c)?;
  let mut dir=root.clone();
  for name in [".cloudsync-direct",r.workspace.as_str(),"recycle-v1",r.operation.as_str()]{
   dir=dir.join(name);security::create_private(&dir)?;
  }
  let live=files.join("file");let tomb=dir.join("object");let neighbor=files.join("neighbor");
  fs::write(&live,b"abc")?;fs::write(&neighbor,b"owned sentinel")?;
  let stamp=crate::remote_store::Store::Local(root.clone()).stat("files/file")?.context("fixture exact stat missing")?;
  let witness={let mut f=security::open_move_locked(&live,false)?;a::held_witness(&mut f,3)?};
  let live_ancestors={let(_,hs)=a::direct_local_path_lease(&root,"files/file")?.context("fixture live ancestors")?;a::chain_ids(&hs)?};
  let key=format!(".cloudsync-direct/{}/recycle-v1/{}/object",r.workspace,r.operation);
  let tomb_ancestors={let(_,hs)=a::direct_local_path_lease(&root,&key)?.context("fixture tomb ancestors")?;a::chain_ids(&hs)?};
  let binding=a::Binding{root,workspace:r.workspace.clone(),destination:r.destination.clone(),operation:r.operation.clone(),original:r.original.clone(),live_ancestors,tomb_ancestors};
  let entry=cloudsync_base::model::Entry{kind:"file".into(),size:3,hash:witness.content.digest.clone(),..Default::default()};
  r.baseline.entry=serde_json::to_string(&entry.wire())?;r.baseline.stamp=serde_json::to_string(&stamp)?;
  r.baseline.physical=witness.physical.clone();r.digest=witness.content.digest.clone();r.acl=witness.acl.clone();
  r.live_parents=ids(&binding.live_ancestors);r.tomb_parents=ids(&binding.tomb_ancestors);
  c.execute("UPDATE main.direct_files SET entry=?2,stamp=?3 WHERE path=?1",params![r.original,r.baseline.entry,r.baseline.stamp])?;
  c.execute("UPDATE main.direct_delete_identity SET physical=?2 WHERE path=?1",params![r.original,r.baseline.physical])?;
   let retain=a::Intent{binding:binding.clone(),direction:a::Direction::Retain,consent_nonce:"f".repeat(32),witness:witness.clone()};
   let restore=a::Intent{binding:binding.clone(),direction:a::Direction::Restore,consent_nonce:"1".repeat(32),witness:witness.clone()};
   if lost_restore{
    a::HeldMove::prepare(retain.clone())?.commit(&mut Bridge{c:&mut c,record:&r,expected:&binding})?;
    assert_eq!(restart_status(&mut c,&r)?,RestartStatus::RetainedHold);
   }
   let intent=if lost_restore{restore}else{retain};
   let mut fault=LostCompletion{bridge:Bridge{c:&mut c,record:&r,expected:&binding},observed:false};
   let err=a::HeldMove::prepare(intent.clone())?.commit(&mut fault).err().context("lost completion must report failure")?;
   assert!(fault.observed&&err.to_string().contains("synthetic lost completion"));
   drop(fault);
   let (old,new)=if lost_restore{(&tomb,&live)}else{(&live,&tomb)};
   a::absent(old)?;
   let actual={let mut f=security::open_move_locked(new,false)?;a::held_witness(&mut f,3)?};
   assert_eq!(actual,witness);
   drop(c);let mut c=super::tests::open(&db)?;
   assert_eq!(restart_status(&mut c,&r)?,RestartStatus::ArmedHold);
   {let mut f=fs::OpenOptions::new().write(true).create_new(true).open(old)?;std::io::Write::write_all(&mut f,b"abc")?;f.sync_all()?;}
   let replacement={let mut f=security::open_move_locked(old,false)?;a::held_witness(&mut f,3)?};
   assert_ne!(replacement.physical,witness.physical);
   assert_eq!(replacement.content.digest,witness.content.digest);
   let fresh="2".repeat(32);
   if lost_restore{assert!(arm_restore(&mut c,&r,&fresh).is_err());}
   else{assert!(arm_retain(&mut c,&r,&fresh).is_err());}
   assert!(a::HeldMove::prepare(intent).is_err());
   assert_eq!(restart_status(&mut c,&r)?,RestartStatus::ArmedHold);
   let actual_again={let mut f=security::open_move_locked(new,false)?;a::held_witness(&mut f,3)?};
   let replacement_again={let mut f=security::open_move_locked(old,false)?;a::held_witness(&mut f,3)?};
   assert_eq!(actual_again,witness);assert_eq!(replacement_again,replacement);
   assert_eq!(fs::read(&neighbor)?,b"owned sentinel");
   let count=c.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='file'",[],|x|x.get::<_,i64>(0))?;
   assert_eq!(count,if lost_restore{0}else{1});
   let (phase,retain_nonce,restore_nonce):(i64,String,Option<String>)=c.query_row(
    "SELECT phase,retain_consent,restore_consent FROM main.direct_recycle_v1 WHERE operation=?1 AND original='file'",
    [&r.operation],|x|Ok((x.get(0)?,x.get(1)?,x.get(2)?)))?;
   assert_eq!(phase,if lost_restore{RESTORE_ARMED}else{RETAIN_ARMED});
   assert_eq!(retain_nonce,"f".repeat(32));
   assert_eq!(restore_nonce,if lost_restore{Some("1".repeat(32))}else{None});
   let baseline_physical:Option<String>=c.query_row("SELECT physical FROM main.direct_delete_identity WHERE path='file'",[],|x|x.get(0)).optional()?;
   assert_eq!(baseline_physical,if lost_restore{None}else{Some(witness.physical.clone())});
   assert_eq!(c.query_row("SELECT COUNT(*) FROM main.direct_files WHERE path='neighbor' AND entry='sentinel' AND stamp='sentinel'",[],|x|x.get::<_,i64>(0))?,1);
   assert_eq!(c.query_row("SELECT COUNT(*) FROM main.direct_dirty",[],|x|x.get::<_,i64>(0))?,if lost_restore{1}else{0});
   assert_eq!(c.query_row("PRAGMA quick_check",[],|x|x.get::<_,String>(0))?,"ok");
   println!("DIRECT_LOST_ACK {}",serde_json::json!({
    "scope_leaf":own.file_name().and_then(|n|n.to_str()).context("fixture scope leaf")?,
    "phase":phase,"baseline_count":count,"original_physical":witness.physical,
    "replacement_physical":replacement.physical,"digest":witness.content.digest,
    "armed_hold":true,"neighbor_unchanged":true,"sql_quick_check":"ok"
   }));
   drop(c);
   }
   Ok(())
  }
}
