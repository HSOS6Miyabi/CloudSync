// Test-only same-FID update journal seam. A dedicated synthetic database stores
// bounded old/new bytes atomically BEFORE any file mutation. No OS registration,
// real projection opener, worker or production route. All authority is supplied.
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, DropBehavior, TransactionBehavior};
use serde::{Deserialize,Serialize};
use std::{fs::File,io::{Read,Seek,SeekFrom,Write}};
use crate::managed_local_security as security;
const LIMIT:usize=1024*1024;
const META_LIMIT:usize=4096;
const DDL:&str="CREATE TABLE projection_intent(slot INTEGER PRIMARY KEY CHECK(slot=1),plan BLOB NOT NULL,old_bytes BLOB NOT NULL,new_bytes BLOB NOT NULL,receipt BLOB)";
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    root:u128, registration:u128, owner_epoch:u128, source_id:u128,
    item_id:String, relative:String, prior_ack:[u8;32], prior_catalog:[u8;32], next_catalog:[u8;32],
    prior_generation:u64, next_generation:u64, token:u64,
    old_bytes:u64, new_bytes:u64, old_digest:[u8;32], new_digest:[u8;32],
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt { plan_digest:[u8;32], item_id:String, next_ack:[u8;32], observed_digest:[u8;32] }
#[derive(Debug,PartialEq,Eq)]
enum Status { OldRetainedHold, NewBytesUnacknowledgedHold, UnknownPartialHold, Completed }
struct Claim { seal:[u8;32], issued:bool }
fn digest(b:&[u8])->[u8;32]{*blake3::hash(b).as_bytes()}
fn plan_raw(p:&Plan)->Result<Vec<u8>>{
    ensure!(p.root!=0&&p.registration!=0&&p.owner_epoch!=0&&p.source_id!=0&&p.token!=0
        &&p.item_id.len()==25&&crate::model::valid_path(&p.relative)
        &&p.prior_generation.checked_add(1)==Some(p.next_generation)
        &&p.prior_catalog!=p.next_catalog&&p.prior_ack!=[0;32]
        &&p.old_bytes<=LIMIT as u64&&p.new_bytes<=LIMIT as u64&&p.old_digest!=p.new_digest,
        "invalid supplied plan");
    let b=serde_json::to_vec(p)?;ensure!(b.len()<=META_LIMIT,"plan extent");Ok(b)
}
fn payloads(p:&Plan,a:&[u8],b:&[u8])->Result<()>{
    ensure!(a.len()<=LIMIT&&b.len()<=LIMIT&&a.len() as u64==p.old_bytes&&b.len() as u64==p.new_bytes
        &&digest(a)==p.old_digest&&digest(b)==p.new_digest,"sealed payload drift");Ok(())
}
fn shape(db:&Connection,empty:bool)->Result<()>{
    let attach:i64=db.query_row("SELECT count(*) FROM pragma_database_list WHERE name NOT IN ('main','temp')",[],|r|r.get(0))?;
    let temp:i64=db.query_row("SELECT count(*) FROM sqlite_temp_master",[],|r|r.get(0))?;
    let writable:i64=db.query_row("PRAGMA writable_schema",[],|r|r.get(0))?;
    let n:i64=db.query_row("SELECT count(*) FROM main.sqlite_master",[],|r|r.get(0))?;
    ensure!(attach==0&&temp==0&&writable==0,"unqualified connection");
    if empty {ensure!(n==0,"not empty");return Ok(());}
    let exact:i64=db.query_row("SELECT count(*) FROM main.sqlite_master WHERE type='table' AND name='projection_intent' AND tbl_name=name AND sql=?1",[DDL],|r|r.get(0))?;
    ensure!(n==1&&exact==1,"unexpected schema");Ok(())
}
fn atomic<T>(db:&mut Connection,f:impl FnOnce(&Connection)->Result<T>)->Result<T>{
    let full:i64=db.query_row("PRAGMA synchronous",[],|r|r.get(0))?;
    ensure!(full==2,"FULL required");
    let mut tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;tx.set_drop_behavior(DropBehavior::Ignore);
    match f(&tx){Ok(v)=>{tx.commit().context("commit unknown, inspect only")?;Ok(v)},
        Err(e)=>{tx.rollback().with_context(||format!("rollback uncertain: {e:#}"))?;Err(e)}}
}
fn bytes_held(file:&mut File,id:&str)->Result<Vec<u8>>{
    ensure!(security::locked_id(file)?==id&&file.metadata()?.len()<=LIMIT as u64,"held item changed");
    file.seek(SeekFrom::Start(0))?;
    let extent=file.metadata()?.len();
    let mut b=Vec::new();(&mut *file).take(extent+1).read_to_end(&mut b)?;
    ensure!(b.len() as u64==extent&&security::locked_id(file)?==id&&file.metadata()?.len()==extent,"held extent/identity drift");
    Ok(b)
}
fn read(db:&Connection,p:&Plan)->Result<(Vec<u8>,Vec<u8>,Option<Receipt>)>{
    shape(db,false)?;
    let count:i64=db.query_row("SELECT count(*) FROM main.projection_intent",[],|r|r.get(0))?;
    ensure!(count==1,"missing/extra intent");
    let expected=plan_raw(p)?;
    let (raw,a,b,receipt):(Vec<u8>,Vec<u8>,Vec<u8>,Option<Vec<u8>>)=db.query_row(
        "SELECT plan,old_bytes,new_bytes,receipt FROM main.projection_intent WHERE slot=1
         AND typeof(plan)='blob' AND length(plan) BETWEEN 1 AND ?1
         AND typeof(old_bytes)='blob' AND length(old_bytes)<=?2
         AND typeof(new_bytes)='blob' AND length(new_bytes)<=?2
         AND (receipt IS NULL OR (typeof(receipt)='blob' AND length(receipt) BETWEEN 1 AND ?1))",
        params![META_LIMIT as i64,LIMIT as i64],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    ensure!(raw==expected,"intent scope changed");payloads(p,&a,&b)?;
    let receipt=receipt.map(|raw|->Result<Receipt>{let v:Receipt=serde_json::from_slice(&raw)?;
        ensure!(serde_json::to_vec(&v)?==raw&&v.plan_digest==digest(&expected)&&v.item_id==p.item_id
            &&v.next_ack!=[0;32]&&v.observed_digest==p.new_digest,"receipt mismatch");Ok(v)}).transpose()?;
    Ok((a,b,receipt))
}
// The exact owner-supplied old ACK/current proof must already be qualified.
// Synthetic fixture passes these typed facts; no production issuer here.
fn arm(db:&mut Connection,p:&Plan,held:&mut File,old:&[u8],new:&[u8])->Result<Claim>{
    let raw=plan_raw(p)?;payloads(p,old,new)?;
    ensure!(bytes_held(held,&p.item_id)?==old,"prior projected bytes changed");
    atomic(db,|tx|{shape(tx,true)?;tx.execute_batch(DDL)?;
        tx.execute("INSERT INTO projection_intent VALUES(1,?1,?2,?3,NULL)",params![raw,old,new])?;
        let (a,b,receipt)=read(tx,p)?;ensure!(a==old&&b==new&&receipt.is_none(),"arm readback");Ok(())})?;
    Ok(Claim{seal:digest(&raw),issued:false})
}
// Owned synthetic file writer only. If any error occurs after set_len begins,
// the old and new payloads remain intact in the journal. Claim cannot retry.
fn apply(db:&Connection,p:&Plan,claim:&mut Claim,held:&mut File,after_truncate:impl FnOnce()->Result<()>)->Result<()>{
    ensure!(claim.seal==digest(&plan_raw(p)?)&&!claim.issued,"wrong/reused in-process claim");
    let (a,b,receipt)=read(db,p)?;ensure!(receipt.is_none()&&bytes_held(held,&p.item_id)?==a,"prior projection or intent changed");
    claim.issued=true;
    held.set_len(0)?;
    after_truncate().context("update uncertain; preserve old/new, no replay")?;
    held.seek(SeekFrom::Start(0))?;held.write_all(&b)?;held.sync_all()?;
    ensure!(bytes_held(held,&p.item_id)?==b,"updated projection unknown");Ok(())
}
fn observe(db:&Connection,p:&Plan,held:&mut File)->Result<Status>{
    let (a,b,receipt)=read(db,p)?;let live=bytes_held(held,&p.item_id)?;
    if receipt.is_some(){ensure!(live==b,"completed projection drift");return Ok(Status::Completed);}
    Ok(if live==a{Status::OldRetainedHold}else if live==b{Status::NewBytesUnacknowledgedHold}else{Status::UnknownPartialHold})
}
fn finish(db:&mut Connection,p:&Plan,claim:&Claim,held:&mut File,ack:[u8;32])->Result<()>{
    ensure!(claim.seal==digest(&plan_raw(p)?)&&claim.issued&&ack!=[0;32],"unqualified supplied ACK/claim");
    let receipt=Receipt{plan_digest:claim.seal,item_id:p.item_id.clone(),next_ack:ack,observed_digest:p.new_digest};
    atomic(db,|tx|{
        let (_,b,old_receipt)=read(tx,p)?;ensure!(old_receipt.is_none()&&bytes_held(held,&p.item_id)?==b,"current bytes/receipt drift");
        ensure!(tx.execute("UPDATE projection_intent SET receipt=?1 WHERE slot=1 AND plan=?2 AND receipt IS NULL",params![serde_json::to_vec(&receipt)?,plan_raw(p)?])?==1,"receipt CAS");
        ensure!(observe(tx,p,held)?==Status::Completed,"receipt readback");Ok(())
    })
}
#[cfg(test)]
mod tests{
    use super::*;
    use rusqlite::OpenFlags;
    use std::path::PathBuf;
    const OLD:&[u8]=b"old payload";const NEW:&[u8]=b"new complete payload";
    struct Fixture{_temp:tempfile::TempDir,target:PathBuf,db:PathBuf}
    impl Fixture{
        fn new()->Result<Self>{
            let t=tempfile::tempdir()?;let root=t.path().join("private");security::create_private(&root)?;
            let target=root.join("display.bin");let mut h=security::open_move_locked(&target,true)?;
            h.write_all(OLD)?;h.sync_all()?;drop(h);
            let db=root.join("intent.sqlite");drop(security::open_move_locked(&db,true)?);
            Ok(Self{_temp:t,target,db})
        }
        fn writer(&self)->Result<Connection>{let db=Connection::open_with_flags(&self.db,OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            db.pragma_update(None,"journal_mode","DELETE")?;db.pragma_update(None,"synchronous","FULL")?;Ok(db)}
        fn open(&self)->Result<File>{self.open_target(true)}
        fn open_target(&self,writable:bool)->Result<File>{
            use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
            let meta=security::ordinary(&self.target,false)?;
            ensure!(meta.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"synthetic nonresident target");
            let prior=security::identity(&self.target,false)?;
            let h=std::fs::OpenOptions::new().read(true).write(writable).share_mode(0)
                .custom_flags(0x00200000|0x00100000).open(&self.target)?;
            ensure!(security::locked_id(&h)?==prior&&h.metadata()?.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,
                "synthetic target changed");
            security::locked_path_matches(&h,&self.target)?;Ok(h)
        }
        fn plan(&self,h:&File)->Result<Plan>{Ok(Plan{root:1,registration:2,owner_epoch:3,source_id:4,
            item_id:security::locked_id(h)?,relative:"display.bin".into(),prior_ack:[5;32],prior_catalog:[6;32],next_catalog:[7;32],
            prior_generation:1,next_generation:2,token:8,old_bytes:OLD.len() as u64,new_bytes:NEW.len() as u64,
            old_digest:digest(OLD),new_digest:digest(NEW)})}
        fn cold(&self,p:&Plan,expected:Status)->Result<()>{
            let before=std::fs::read(&self.db)?;let ro=Connection::open_with_flags(&self.db,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut h=self.open_target(false)?;assert_eq!(observe(&ro,p,&mut h)?,expected);
            drop(ro);assert_eq!(std::fs::read(&self.db)?,before);Ok(())
        }
    }
    #[test]
    fn v3_same_fid_update_payloads_armed_before_write_and_receipt()->Result<()>{
        let f=Fixture::new()?;let mut h=f.open()?;let p=f.plan(&h)?;let mut db=f.writer()?;
        let mut claim=arm(&mut db,&p,&mut h,OLD,NEW)?;
        assert_eq!(observe(&db,&p,&mut h)?,Status::OldRetainedHold);
        assert!(finish(&mut db,&p,&claim,&mut h,[9;32]).is_err());
        apply(&db,&p,&mut claim,&mut h,||Ok(()))?;
        assert_eq!(observe(&db,&p,&mut h)?,Status::NewBytesUnacknowledgedHold);
        assert!(apply(&db,&p,&mut claim,&mut h,||Ok(())).is_err());
        finish(&mut db,&p,&claim,&mut h,[9;32])?;
        assert_eq!(security::locked_id(&h)?,p.item_id);
        assert_eq!(bytes_held(&mut h,&p.item_id)?,NEW);
        let(a,b,_)=read(&db,&p)?;assert_eq!(a,OLD);assert_eq!(b,NEW);
        drop(db);drop(h);f.cold(&p,Status::Completed)
    }
    #[test]
    fn v3_same_fid_update_interrupted_and_late_drift_keep_both_payloads()->Result<()>{
        let f=Fixture::new()?;let mut h=f.open()?;let p=f.plan(&h)?;let mut db=f.writer()?;
        let mut claim=arm(&mut db,&p,&mut h,OLD,NEW)?;
        assert!(apply(&db,&p,&mut claim,&mut h,||anyhow::bail!("synthetic interrupted after truncate")).is_err());
        assert!(apply(&db,&p,&mut claim,&mut h,||Ok(())).is_err());
        assert!(finish(&mut db,&p,&claim,&mut h,[9;32]).is_err());
        let(a,b,receipt)=read(&db,&p)?;assert_eq!(a,OLD);assert_eq!(b,NEW);assert!(receipt.is_none());
        drop(claim);drop(h);drop(db);f.cold(&p,Status::UnknownPartialHold)?;
        let g=Fixture::new()?;let mut h=g.open()?;let p=g.plan(&h)?;let mut db=g.writer()?;
        let mut claim=arm(&mut db,&p,&mut h,OLD,NEW)?;
        h.seek(SeekFrom::Start(0))?;h.write_all(b"user")?;h.sync_all()?;
        let changed=bytes_held(&mut h,&p.item_id)?;
        assert!(apply(&db,&p,&mut claim,&mut h,||Ok(())).is_err());
        assert_eq!(bytes_held(&mut h,&p.item_id)?,changed);
        let(a,b,receipt)=read(&db,&p)?;assert_eq!(a,OLD);assert_eq!(b,NEW);assert!(receipt.is_none());
        drop(db);drop(h);g.cold(&p,Status::UnknownPartialHold)
    }
}
