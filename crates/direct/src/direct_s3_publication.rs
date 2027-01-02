//! Durable Direct-only uncertainty fence. No replay, provider CAS, or clear
//! path is inferred from ordinary PUT/multipart or readback outcomes.
//! A binary predating this fence cannot qualify an unresolved index: never
//! downgrade or remove its records before separately authorized recovery.
use anyhow::{ensure,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
use cloudsync_base::model::{self,Entry};

const TABLE:&str="direct_s3_publication_v1";
const MARKER:&str="direct_s3_publication_required_v1";
const DDL:&str="CREATE TABLE direct_s3_publication_v1(
        id TEXT PRIMARY KEY,path TEXT NOT NULL UNIQUE,target TEXT NOT NULL,
        epoch TEXT NOT NULL,destination TEXT NOT NULL,storage TEXT NOT NULL,owner_digest TEXT NOT NULL,
        old_entry TEXT,old_stamp TEXT,old_shard INTEGER,desired_entry TEXT NOT NULL,desired_digest TEXT NOT NULL,desired_size TEXT NOT NULL,
        phase TEXT NOT NULL CHECK(phase='dispatch_uncertain')) WITHOUT ROWID";
const HOLD:&str="Direct S3 publication outcome unresolved; protective conflict requires qualified recovery";

#[derive(Debug)]
pub(super) struct Hold;
impl std::fmt::Display for Hold{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(HOLD)}
}
impl std::error::Error for Hold{}

// A provider/config switch cannot bypass the same local workspace's fence.
// Preserve unknown schema, shadow, marker, trigger or uncertain attempt.
pub(super) fn gate(db:&Connection)->Result<()>{
    let marker:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key=?1 COLLATE NOCASE)",[MARKER],|r|r.get(0))?;
    let shadow:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name=?1 COLLATE NOCASE)",[TABLE],|r|r.get(0))?;
    ensure!(!marker&&!shadow,Hold);
    let table:Option<(String,Option<String>)>=db.query_row("SELECT type,sql FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE",[TABLE],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if let Some((kind,sql))=table{
        ensure!(kind=="table"&&sql.as_deref()==Some(DDL),Hold);
        verify_no_triggers(db)?;
        let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_s3_publication_v1)",[],|r|r.get(0))?;
        ensure!(!pending,Hold);
    }
    Ok(())
}
fn verify_no_triggers(db:&Connection)->Result<()>{
    let triggers:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN('direct_s3_publication_v1','meta','direct_files','direct_dirty','client_pending','direct_delete_identity')) OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN('direct_s3_publication_v1','meta','direct_files','direct_dirty','client_pending','direct_delete_identity'))",[],|r|r.get(0))?;
    ensure!(!triggers,Hold);Ok(())
}
fn verify_schema_and_durability(db:&Connection)->Result<()>{
    let table:Option<(String,Option<String>)>=db.query_row("SELECT type,sql FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE",[TABLE],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    ensure!(table.as_ref().is_some_and(|(kind,sql)|kind=="table"&&sql.as_deref()==Some(DDL)),Hold);
    ensure!(db.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0))?>=2,"Direct S3 publication witness requires durable SQLite synchronization");
    verify_no_triggers(db)
}
pub(super) struct Attempt{id:String,marker:String,path:String,target:String,owner_digest:String,old_entry:Option<String>,old_stamp:Option<String>,old_shard:Option<i64>,desired_entry:String,desired_digest:String,desired_size:String}
impl Attempt{
    pub(super) fn verify_before_commit(&self,tx:&Transaction<'_>,owner:&[u8])->Result<()>{
        verify_schema_and_durability(tx)?;
        ensure!(model::digest(owner)==self.owner_digest,"Direct S3 current owner changed");
        let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_s3_publication_v1 WHERE id=?1 AND path=?2 AND target=?3 AND owner_digest=?4 AND desired_entry=?5 AND desired_digest=?6 AND desired_size=?7 AND phase='dispatch_uncertain' AND epoch=(SELECT value FROM main.meta WHERE key='epoch') AND destination=(SELECT value FROM main.meta WHERE key='direct_destination') AND storage=(SELECT value FROM main.meta WHERE key='direct_storage') AND old_entry IS ?9 AND old_stamp IS ?10 AND old_shard IS ?11 AND old_entry IS (SELECT entry FROM main.direct_files WHERE path=?2) AND old_stamp IS (SELECT stamp FROM main.direct_files WHERE path=?2) AND old_shard IS (SELECT shard FROM main.direct_files WHERE path=?2) AND EXISTS(SELECT 1 FROM main.client_pending WHERE path=?2) AND EXISTS(SELECT 1 FROM main.meta WHERE key=?8 AND value=?12))",params![&self.id,&self.path,&self.target,&self.owner_digest,&self.desired_entry,&self.desired_digest,&self.desired_size,MARKER,&self.old_entry,&self.old_stamp,self.old_shard,&self.marker],|r|r.get(0))?;
        ensure!(matches,"Direct S3 original baseline or marker changed; preserve witness");
        Ok(())
    }
    // Called only after the qualified current full read, in the SAME local
    // transaction as new baseline/dirty shard/pending settlement.
    pub(super) fn retire(&self,tx:&Transaction<'_>,stamp:&crate::remote_store::Stat)->Result<()>{
        ensure!(stamp.file&&stamp.size.to_string()==self.desired_size,"Direct S3 final verified stamp differs");
        let stamp=serde_json::to_string(stamp)?;let shard=model::prefix(&self.path) as i64;
        ensure!(tx.execute("DELETE FROM main.direct_s3_publication_v1 WHERE id=?1 AND path=?2 AND target=?3 AND owner_digest=?4 AND desired_entry=?5 AND desired_digest=?6 AND desired_size=?7 AND phase='dispatch_uncertain' AND epoch=(SELECT value FROM main.meta WHERE key='epoch') AND destination=(SELECT value FROM main.meta WHERE key='direct_destination') AND storage=(SELECT value FROM main.meta WHERE key='direct_storage') AND old_entry IS ?10 AND old_stamp IS ?11 AND old_shard IS ?12 AND desired_entry=(SELECT entry FROM main.direct_files WHERE path=?2) AND EXISTS(SELECT 1 FROM main.direct_files WHERE path=?2 AND stamp=?8 AND shard=?9) AND NOT EXISTS(SELECT 1 FROM main.client_pending WHERE path=?2) AND EXISTS(SELECT 1 FROM main.direct_dirty WHERE shard=?9) AND NOT EXISTS(SELECT 1 FROM main.direct_delete_identity WHERE path=?2)",params![&self.id,&self.path,&self.target,&self.owner_digest,&self.desired_entry,&self.desired_digest,&self.desired_size,stamp,shard,&self.old_entry,&self.old_stamp,self.old_shard])?==1,"Direct S3 journal or matching baseline changed");
        // All members of one window share a durable gate. Only the last
        // verified receipt can release it. An interrupted batch stays held.
        let remaining:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_s3_publication_v1)",[],|r|r.get(0))?;
        if !remaining {
            ensure!(tx.execute("DELETE FROM main.meta WHERE key=?1 AND value=?2",params![MARKER,&self.marker])?==1,"Direct S3 marker changed");
        }
        Ok(())
    }
}
#[doc(hidden)] pub fn begin(db:&Connection,path:&str,target:&str,old:&Entry,desired:&Entry,owner:&[u8])->Result<Attempt>{
    begin_with_wire(db,path,target,old,desired,desired,false,owner)
}

pub(super) fn begin_with_wire(db:&Connection,path:&str,target:&str,old:&Entry,desired:&Entry,wire:&Entry,allow_same_plaintext:bool,owner:&[u8])->Result<Attempt>{
    Ok(begin_batch_with_wire(db,&[(path,target,old,desired,wire,allow_same_plaintext)],owner)?.remove(0))
}

/// Arm the entire bounded window atomically, before dispatching any request.
/// A legacy reader still observes the original marker and refuses replay.
pub(super) fn begin_batch(db:&Connection,entries:&[(&str,&str,&Entry,&Entry)],owner:&[u8])->Result<Vec<Attempt>>{
    let wrapped:Vec<_>=entries.iter().map(|&(p,t,o,d)|(p,t,o,d,d,false)).collect();
    begin_batch_with_wire(db,&wrapped,owner)
}

pub(super) fn begin_batch_with_wire(db:&Connection,entries:&[(&str,&str,&Entry,&Entry,&Entry,bool)],owner:&[u8])->Result<Vec<Attempt>>{
    ensure!(!entries.is_empty()&&entries.len()<=cloudsync_base::transfer::MAX_FILE_PARALLELISM,"invalid S3 publication window");
    gate(db)?;verify_no_triggers(db)?;
    ensure!(db.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0))?>=2,"Direct S3 publication witness requires durable SQLite synchronization");
    let tx=db.unchecked_transaction()?;
    tx.execute_batch(&DDL.replacen("CREATE TABLE ","CREATE TABLE IF NOT EXISTS main.",1))?;
    verify_schema_and_durability(&tx)?;
    let epoch:String=tx.query_row("SELECT value FROM main.meta WHERE key='epoch'",[],|r|r.get(0))?;
    let destination:String=tx.query_row("SELECT value FROM main.meta WHERE key='direct_destination'",[],|r|r.get(0))?;
    let storage:String=tx.query_row("SELECT value FROM main.meta WHERE key='direct_storage'",[],|r|r.get(0))?;
    // Bind the owner already verified by the ordinary cooperative pass, never
    // a newly manufactured remote credential or authorization.
    ensure!(serde_json::to_vec(&serde_json::json!({"version":1,"workspace":&epoch}))?.as_slice()==owner&&!destination.is_empty()&&!storage.is_empty(),"Direct S3 owner binding changed");
    let marker=model::new_id();
    let mut attempts=Vec::with_capacity(entries.len());
    for &(path,target,old,desired,wire,allow_same_plaintext) in entries{
        ensure!(model::valid_path(path)&&target==format!("files/{path}")&&desired.kind=="file"&&desired.valid()&&wire.kind=="file"&&wire.valid()&&
            (!old.exists()||old.kind=="file")&&(allow_same_plaintext||!old.same(desired)),"invalid Direct S3 publication witness");
        let prior:Option<(String,String,i64)>=tx.query_row("SELECT entry,stamp,shard FROM main.direct_files WHERE path=?1",[path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        let actual_old:Entry=prior.as_ref().map(|(e,_,_)|serde_json::from_str(e)).transpose()?.unwrap_or_default();
        ensure!(serde_json::to_string(&actual_old.wire())?==serde_json::to_string(&old.wire())?,"Direct S3 original baseline changed");
        ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM main.client_pending WHERE path=?1)",[path],|r|r.get::<_,bool>(0))?,"Direct S3 publication missing pending path");
        ensure!(prior.as_ref().is_none_or(|(_,_,shard)|*shard==model::prefix(path) as i64),"Direct S3 original baseline shard changed");
        let (old_entry,old_stamp,old_shard)=prior.map_or((None,None,None),|(e,s,k)|(Some(e),Some(s),Some(k)));
        let id=if attempts.is_empty(){marker.clone()}else{model::new_id()};
        let a=Attempt{id,marker:marker.clone(),path:path.to_owned(),target:target.to_owned(),owner_digest:model::digest(owner),old_entry,old_stamp,old_shard,
            desired_entry:serde_json::to_string(&desired.wire())?,desired_digest:wire.hash.clone(),desired_size:wire.size.to_string()};
        tx.execute("INSERT INTO main.direct_s3_publication_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'dispatch_uncertain')",params![&a.id,&a.path,&a.target,epoch,destination,storage,&a.owner_digest,&a.old_entry,&a.old_stamp,a.old_shard,&a.desired_entry,&a.desired_digest,&a.desired_size])?;
        attempts.push(a);
    }
    tx.execute("INSERT INTO main.meta VALUES(?1,?2)",params![MARKER,&marker])?;
    tx.commit()?;Ok(attempts)
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]
 fn direct_s3_uncertain_guard_atomic_retire_rollback_and_unknown_schema()->Result<()>{
    let db=Connection::open_in_memory()?;
    db.execute_batch("PRAGMA synchronous=FULL;
        CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        INSERT INTO meta VALUES('epoch','fixture-epoch'),('direct_destination','fixture-scope'),('direct_storage','fixture-storage');
        CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER,entry TEXT,stamp TEXT);
        CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);
        CREATE TABLE client_pending(path TEXT PRIMARY KEY);
        CREATE TABLE direct_delete_identity(path TEXT PRIMARY KEY);
        INSERT INTO client_pending VALUES('owned.bin');")?;
    let owner=serde_json::to_vec(&serde_json::json!({"version":1,"workspace":"fixture-epoch"}))?;
    let old=Entry{kind:"file".into(),hash:model::digest(b"old"),size:3,..Default::default()};
    let desired=Entry{kind:"file".into(),hash:model::digest(b"new"),size:3,..Default::default()};
    let path="owned.bin";let shard=model::prefix(path) as i64;
    let stamp=crate::remote_store::Stat{file:true,size:3,modified:Some("fixture verified".into())};
    let prior=serde_json::to_string(&old.wire())?;
    db.execute("INSERT INTO direct_files VALUES(?1,?2,?3,'prior-stamp')",params![path,shard,&prior])?;
    gate(&db)?;
    ensure!(begin(&db,path,"files/other.bin",&old,&desired,&owner).is_err(),"wrong target accepted");
    ensure!(begin(&db,path,"files/owned.bin",&old,&desired,b"wrong owner").is_err(),"wrong owner accepted");
    db.execute("UPDATE direct_files SET shard=?1 WHERE path=?2",params![shard+1,path])?;
    ensure!(begin(&db,path,"files/owned.bin",&old,&desired,&owner).is_err(),"wrong original shard accepted");
    db.execute("UPDATE direct_files SET shard=?1 WHERE path=?2",params![shard,path])?;
    gate(&db)?;
    assert_eq!(db.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE name=?1",[TABLE],|r|r.get::<_,i64>(0))?,0);
    let attempt=begin(&db,path,"files/owned.bin",&old,&desired,&owner)?;
    ensure!(gate(&db).err().is_some_and(|e|e.downcast_ref::<Hold>().is_some()),"unknown write not held");
    assert_eq!(db.query_row("SELECT old_shard FROM direct_s3_publication_v1 WHERE path=?1",[path],|r|r.get::<_,i64>(0))?,shard);
    {
        let tx=db.unchecked_transaction()?;
        tx.execute("UPDATE direct_files SET shard=?1 WHERE path=?2",params![shard+1,path])?;
        ensure!(attempt.verify_before_commit(&tx,&owner).is_err(),"changed original shard admitted");
    }
    {
        let tx=db.unchecked_transaction()?;
        attempt.verify_before_commit(&tx,&owner)?;
        let desired_wire=serde_json::to_string(&desired.wire())?;
        tx.execute("UPDATE direct_files SET entry=?1,stamp=?2 WHERE path=?3",params![desired_wire,serde_json::to_string(&stamp)?,path])?;
        tx.execute("INSERT INTO direct_dirty VALUES(?1)",[shard])?;
        tx.execute("DELETE FROM client_pending WHERE path=?1",[path])?;
        // A different stamp must never retire the witness.
        let wrong=crate::remote_store::Stat{file:true,size:3,modified:Some("wrong-stamp".into())};
        ensure!(attempt.retire(&tx,&wrong).is_err(),"mismatched final stamp retired");
        attempt.retire(&tx,&stamp)?;
        // Simulate local transaction failure: no COMMIT, retaining original
        // baseline/pending/marker together even after retirement statements.
    }
    ensure!(gate(&db).is_err(),"rollback erased uncertainty");
    ensure!(db.query_row("SELECT entry FROM direct_files WHERE path=?1",[path],|r|r.get::<_,String>(0))?==prior&&
        db.query_row("SELECT COUNT(*) FROM client_pending",[],|r|r.get::<_,i64>(0))?==1,"rollback lost original state");
    assert_eq!(db.query_row("SELECT COUNT(*) FROM direct_s3_publication_v1",[],|r|r.get::<_,i64>(0))?,1);
    let fixture=Connection::open_in_memory()?;
    fixture.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);")?;
    gate(&fixture)?;
    fixture.execute("INSERT INTO meta VALUES(?1,'untrusted marker')",[MARKER])?;
    ensure!(gate(&fixture).err().is_some_and(|e|e.downcast_ref::<Hold>().is_some()),"unknown marker not held");
    fixture.execute("DELETE FROM meta",[])?;
    fixture.execute_batch("CREATE TABLE direct_s3_publication_v1(wrong TEXT);")?;
    ensure!(gate(&fixture).err().is_some_and(|e|e.downcast_ref::<Hold>().is_some()),"unknown schema not held");
    Ok(())
 }

 #[test]
 fn direct_s3_wire_transform_retires_against_plaintext_baseline()->Result<()>{
    let db=Connection::open_in_memory()?;
    db.execute_batch("PRAGMA synchronous=FULL;
        CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        INSERT INTO meta VALUES('epoch','fixture-epoch'),('direct_destination','fixture-scope'),('direct_storage','fixture-storage');
        CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER,entry TEXT,stamp TEXT);
        CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);
        CREATE TABLE client_pending(path TEXT PRIMARY KEY);
        CREATE TABLE direct_delete_identity(path TEXT PRIMARY KEY);
        INSERT INTO client_pending VALUES('doc.txt');")?;
    let owner=serde_json::to_vec(&serde_json::json!({"version":1,"workspace":"fixture-epoch"}))?;
    let old=Entry::default();
    let plain=Entry{kind:"file".into(),hash:model::digest(b"hello plaintext world"),size:21,..Default::default()};
    let wire=Entry{kind:"file".into(),hash:model::digest(b"cscomp-wire"),size:11,..Default::default()};
    let shard=model::prefix("doc.txt") as i64;
    let attempt=begin_with_wire(&db,"doc.txt","files/doc.txt",&old,&plain,&wire,false,&owner)?;
    assert!(gate(&db).is_err());
    {
        let tx=db.unchecked_transaction()?;
        attempt.verify_before_commit(&tx,&owner)?;
        tx.execute("INSERT INTO direct_files VALUES('doc.txt',?1,?2,?3)",params![shard,serde_json::to_string(&plain.wire())?,serde_json::to_string(&crate::remote_store::Stat{file:true,size:11,modified:Some("wire-ok".into())})?])?;
        tx.execute("INSERT INTO direct_dirty VALUES(?1)",[shard])?;
        tx.execute("DELETE FROM client_pending WHERE path='doc.txt'",[])?;
        // Wrong (plaintext) stamp size must be refused.
        let wrong_stamp=crate::remote_store::Stat{file:true,size:21,modified:Some("wire-ok".into())};
        assert!(attempt.retire(&tx,&wrong_stamp).is_err());
        let good_stamp=crate::remote_store::Stat{file:true,size:11,modified:Some("wire-ok".into())};
        attempt.retire(&tx,&good_stamp)?;
        tx.commit()?;
    }
    gate(&db)?;
    Ok(())
 }
}