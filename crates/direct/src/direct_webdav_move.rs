//! Durable, Direct-only file MOVE witness. An unresolved dispatch cannot be
//! inferred safe from a 503, an existing stage, an ETag or matching bytes.
use anyhow::{ensure,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
use cloudsync_base::{model::{self,Entry},ordinary_file::Identity};
use crate::remote_store::DirectWebdavMoveWitness;

const TABLE:&str="direct_webdav_move_v1";
const DDL:&str="CREATE TABLE direct_webdav_move_v1(
        id TEXT PRIMARY KEY,path TEXT NOT NULL UNIQUE,epoch TEXT NOT NULL,destination TEXT NOT NULL,
        old_entry TEXT,old_stamp TEXT,desired_entry TEXT NOT NULL,stage TEXT NOT NULL,
        stage_digest TEXT NOT NULL,stage_size TEXT NOT NULL,stage_strong_etag TEXT,
        prior_observation TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase='dispatch_uncertain')) WITHOUT ROWID";
const MARKER:&str="direct_webdav_move_required_v1";
const HOLD:&str="Direct WebDAV MOVE outcome unresolved; protective conflict requires qualified recovery; preserve local and remote versions";
#[derive(Debug)]
pub(super) struct Hold;
impl std::fmt::Display for Hold{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(HOLD)}
}
impl std::error::Error for Hold{}


// This holds only the affected Direct workspace, before any ordinary scan,
// pending deletion or pre-shard write. Other workspaces and providers never
// create this table/marker. A provider switch cannot erase a held attempt.
pub(super) fn gate(db:&Connection)->Result<()> {
    let marker:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key=?1 COLLATE NOCASE)",[MARKER],|r|r.get(0))?;
    let shadow:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name=?1 COLLATE NOCASE)",[TABLE],|r|r.get(0))?;
    ensure!(!marker&&!shadow,Hold);
    let table:Option<(String,Option<String>)>=db.query_row("SELECT type,sql FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE",[TABLE],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    if let Some((kind,sql))=table{
        ensure!(kind=="table"&&sql.as_deref()==Some(DDL),Hold);
        verify_no_triggers(db)?;
        let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_webdav_move_v1)",[],|r|r.get(0))?;
        ensure!(!pending,Hold);
    }
    Ok(())
}

fn verify_no_triggers(db:&Connection)->Result<()>{
    let triggers:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN('direct_webdav_move_v1','meta','direct_files','direct_dirty','client_pending','direct_delete_identity')) OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN('direct_webdav_move_v1','meta','direct_files','direct_dirty','client_pending','direct_delete_identity'))",[],|r|r.get(0))?;
    ensure!(!triggers,Hold);
    Ok(())
}
#[derive(Clone)]
struct BidirIntent{op_id:String,action:String,aux_path:Option<String>,base:Option<Identity>,target:Identity}
fn qualify_bidir(db:&Connection,path:&str,intent:&BidirIntent,state:&str)->Result<()>{
    let triggers:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN('direct_bidirectional_journal_v1','direct_bidirectional_baseline_v1','direct_bidirectional_protected_v1')) OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN('direct_bidirectional_journal_v1','direct_bidirectional_baseline_v1','direct_bidirectional_protected_v1'))",[],|r|r.get(0))?;
    ensure!(!triggers,Hold);
    ensure!(db.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key='direct_reverse_required_v1' COLLATE BINARY AND value='bidirectional-v1') AND NOT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name COLLATE NOCASE IN('direct_bidirectional_journal_v1','direct_bidirectional_baseline_v1','direct_bidirectional_protected_v1'))",[],|r|r.get::<_,bool>(0))?,Hold);
    let matches:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_bidirectional_journal_v1 WHERE op_id=?1 AND path=?2 AND state=?3 AND action=?4 AND aux_path IS ?5 AND base_size IS ?6 AND base_digest IS ?7 AND target_size=?8 AND target_digest=?9)",params![&intent.op_id,path,state,&intent.action,intent.aux_path.as_deref(),intent.base.as_ref().map(|v|v.size as i64),intent.base.as_ref().map(|v|v.digest.as_str()),intent.target.size as i64,&intent.target.digest],|r|r.get(0))?;
    ensure!(matches,"Direct WebDAV bidirectional publication journal changed; preserve versions");
    Ok(())
}
fn verify_bidir_old_baseline(db:&Connection,path:&str)->Result<()>{
    let prior:Option<String>=db.query_row("SELECT entry FROM main.direct_files WHERE path=?1",[path],|r|r.get(0)).optional()?;
    let actual_old:Entry=prior.as_ref().map(|e|serde_json::from_str(e)).transpose()?.unwrap_or_default();
    let baseline:Option<(String,i64,String)>=db.query_row("SELECT kind,size,digest FROM main.direct_bidirectional_baseline_v1 WHERE path=?1",[path],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    ensure!(match baseline{None=>prior.is_none(),Some((kind,size,digest))=>prior.is_some()&&actual_old.kind==kind&&size>=0&&actual_old.size==size as u64&&actual_old.hash==digest},"Direct WebDAV bidirectional baseline mismatch");
    Ok(())
}
pub(super) struct Attempt{id:String,path:String,bidir:Option<BidirIntent>}
#[doc(hidden)] pub fn begin(db:&Connection,path:&str,old:&Entry,desired:&Entry,witness:&DirectWebdavMoveWitness)->Result<Attempt>{
    begin_with_wire(db,path,old,desired,desired,witness)
}
pub(super) fn begin_with_wire(db:&Connection,path:&str,old:&Entry,desired:&Entry,wire:&Entry,witness:&DirectWebdavMoveWitness)->Result<Attempt>{
    begin_inner(db,path,Some(old),desired,wire,witness,None)
}
pub(super) fn begin_bidirectional(db:&Connection,path:&str,op_id:&str,action:&str,aux_path:Option<&str>,expected_remote:Option<&Identity>,desired:&Entry,witness:&DirectWebdavMoveWitness)->Result<Attempt>{
    begin_bidirectional_with_wire(db,path,op_id,action,aux_path,expected_remote,desired,desired,witness)
}
pub(super) fn begin_bidirectional_with_wire(db:&Connection,path:&str,op_id:&str,action:&str,aux_path:Option<&str>,expected_remote:Option<&Identity>,desired:&Entry,wire:&Entry,witness:&DirectWebdavMoveWitness)->Result<Attempt>{
    ensure!(op_id.len()==32&&op_id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()),"invalid Direct bidirectional journal identifier");
    // Only new-target no-overwrite MOVE is qualified. Generic tagged
    // destination If on MOVE is not a proven atomic replacement contract.
    ensure!(expected_remote.is_none(),"Direct WebDAV bidirectional atomic destination replacement unsupported");
    let prior:serde_json::Value=serde_json::from_str(&witness.prior_observation)?;
    ensure!(prior.get("exists").and_then(serde_json::Value::as_bool)==Some(false),"Direct WebDAV new target not proved absent");
    ensure!(match action{"PUSH_CREATE"=>aux_path.is_none(),"RENAME_TO_REMOTE"=>aux_path.is_some_and(model::valid_path),_=>false}
        &&desired.size<=i64::MAX as u64,"invalid Direct WebDAV bidirectional creation intent");
    let intent=BidirIntent{op_id:op_id.to_owned(),action:action.to_owned(),aux_path:aux_path.map(str::to_owned),base:expected_remote.cloned(),target:Identity{size:desired.size,digest:desired.hash.clone()}};
    begin_inner(db,path,None,desired,wire,witness,Some(intent))
}
fn begin_inner(db:&Connection,path:&str,old:Option<&Entry>,desired:&Entry,wire:&Entry,witness:&DirectWebdavMoveWitness,bidir:Option<BidirIntent>)->Result<Attempt>{
    gate(db)?;
    verify_no_triggers(db)?;
    ensure!(model::valid_path(path)&&witness.target==format!("files/{path}")&&desired.kind=="file"&&desired.valid()&&wire.kind=="file"&&wire.valid()&&wire.size==witness.size&&wire.hash==witness.digest,"invalid Direct WebDAV MOVE witness");
    ensure!(db.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0))?>=2,"Direct WebDAV MOVE witness requires durable SQLite synchronization");
    // Index::open establishes WAL + FULL. No transaction spans the network.
    let tx=db.unchecked_transaction()?;
    tx.execute_batch(&DDL.replacen("CREATE TABLE ","CREATE TABLE IF NOT EXISTS main.",1))?;
    let epoch:String=tx.query_row("SELECT value FROM main.meta WHERE key='epoch'",[],|r|r.get(0))?;
    let destination:String=tx.query_row("SELECT value FROM main.meta WHERE key='direct_destination'",[],|r|r.get(0))?;
    let prior:Option<(String,String)>=tx.query_row("SELECT entry,stamp FROM main.direct_files WHERE path=?1",[path],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let actual_old:Entry=prior.as_ref().map(|(e,_)|serde_json::from_str(e)).transpose()?.unwrap_or_default();
    if let Some(old)=old{
        ensure!(serde_json::to_string(&actual_old.wire())?==serde_json::to_string(&old.wire())?,"Direct WebDAV original baseline changed");
        ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM main.client_pending WHERE path=?1)",[path],|r|r.get::<_,bool>(0))?,"Direct WebDAV publication missing pending path");
    }else{
        let intent=bidir.as_ref().ok_or(Hold)?;
        qualify_bidir(&tx,path,intent,"PENDING")?;
        // The old baseline and current remote predecessor are separate:
        // conflict-copy may already have preserved a divergent remote object.
        verify_bidir_old_baseline(&tx,path)?;
        // Ordinary MOVE gate uses client_pending as a durable compatibility
        // witness. Create it only in the same transaction as exact bidirectional
        // intent qualification and the existing MOVE journal.
        tx.execute("INSERT OR IGNORE INTO main.client_pending(path) VALUES(?1)",[path])?;
    }
    let (old_entry,old_stamp)=prior.map_or((None,None),|(e,s)|(Some(e),Some(s)));
    let id=bidir.as_ref().map(|v|v.op_id.clone()).unwrap_or_else(model::new_id);
    tx.execute("INSERT INTO main.direct_webdav_move_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'dispatch_uncertain')",params![&id,path,epoch,destination,old_entry,old_stamp,serde_json::to_string(&desired.wire())?,&witness.stage,&witness.digest,witness.size.to_string(),&witness.stage_strong_etag,&witness.prior_observation])?;
    tx.execute("INSERT INTO main.meta VALUES(?1,?2)",params![MARKER,&id])?;
    tx.commit()?;
    Ok(Attempt{id,path:path.to_owned(),bidir})
}
impl Attempt{
    pub(super) fn verify_before_commit(&self,tx:&Transaction<'_>)->Result<()>{
        let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_webdav_move_v1 WHERE id=?1 AND path=?2 AND phase='dispatch_uncertain' AND epoch=(SELECT value FROM main.meta WHERE key='epoch') AND destination=(SELECT value FROM main.meta WHERE key='direct_destination') AND old_entry IS (SELECT entry FROM main.direct_files WHERE path=?2) AND old_stamp IS (SELECT stamp FROM main.direct_files WHERE path=?2) AND EXISTS(SELECT 1 FROM main.client_pending WHERE path=?2) AND EXISTS(SELECT 1 FROM main.meta WHERE key=?3 AND value=?1))",params![&self.id,&self.path,MARKER],|r|r.get(0))?;
        ensure!(matches,"Direct WebDAV MOVE original baseline or marker changed; preserve witness");
        if let Some(intent)=&self.bidir{qualify_bidir(tx,&self.path,intent,"PENDING")?;verify_bidir_old_baseline(tx,&self.path)?;}
        Ok(())
    }
    // Confirmed publication only. The existing atomic baseline transaction
    // must establish exact desired entry, dirty shard and cleared pending row.
    // No recovery/clear API is exposed for an unresolved dispatch.
    pub(super) fn retire(&self,tx:&Transaction<'_>)->Result<()>{
        if let Some(intent)=&self.bidir{
            qualify_bidir(tx,&self.path,intent,"SETTLED")?;
            ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_bidirectional_baseline_v1 WHERE path=?1 AND kind='file' AND size=?2 AND digest=?3)",params![&self.path,intent.target.size as i64,&intent.target.digest],|r|r.get::<_,bool>(0))?,"Direct WebDAV bidirectional committed baseline missing");
        }
        ensure!(tx.execute("DELETE FROM main.direct_webdav_move_v1 WHERE id=?1 AND path=?2 AND phase='dispatch_uncertain' AND epoch=(SELECT value FROM main.meta WHERE key='epoch') AND destination=(SELECT value FROM main.meta WHERE key='direct_destination') AND desired_entry=(SELECT entry FROM main.direct_files WHERE path=?2) AND NOT EXISTS(SELECT 1 FROM main.client_pending WHERE path=?2) AND EXISTS(SELECT 1 FROM main.direct_dirty WHERE shard=(SELECT shard FROM main.direct_files WHERE path=?2)) AND NOT EXISTS(SELECT 1 FROM main.direct_delete_identity WHERE path=?2)",params![&self.id,&self.path])?==1,"Direct WebDAV MOVE journal or matching baseline changed");
        ensure!(tx.execute("DELETE FROM main.meta WHERE key=?1 AND value=?2",params![MARKER,&self.id])?==1,"Direct WebDAV MOVE marker changed");
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn fixture(path:&std::path::Path)->Connection{
        let db=Connection::open(path).unwrap();db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;
            CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);INSERT INTO meta VALUES('epoch','e'),('direct_destination','d');
            CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER,entry TEXT,stamp TEXT);
            CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);CREATE TABLE direct_delete_identity(path TEXT PRIMARY KEY,physical TEXT);
            CREATE TABLE client_pending(path TEXT PRIMARY KEY);INSERT INTO client_pending VALUES('a');").unwrap();db
    }
    fn desired()->Entry{Entry{kind:"file".into(),size:3,hash:model::digest(b"new"),..Default::default()}}
    fn witness(e:&Entry)->DirectWebdavMoveWitness{DirectWebdavMoveWitness{stage:"files/.cloudsync-upload-0123456789abcdef0123456789abcdef".into(),target:"files/a".into(),size:e.size,digest:e.hash.clone(),stage_strong_etag:None,prior_observation:"{\"exists\":null}".into()}}
    fn bidir_fixture(path:&std::path::Path)->Connection{
        let db=fixture(path);
        db.execute_batch("DELETE FROM client_pending;
            INSERT INTO meta VALUES('direct_reverse_required_v1','bidirectional-v1');
            CREATE TABLE direct_bidirectional_baseline_v1(path TEXT PRIMARY KEY,kind TEXT,size INTEGER,digest TEXT);
            CREATE TABLE direct_bidirectional_protected_v1(path TEXT PRIMARY KEY,reason TEXT);
            CREATE TABLE direct_bidirectional_journal_v1(op_id TEXT PRIMARY KEY,path TEXT,action TEXT,base_size INTEGER,base_digest TEXT,target_size INTEGER,target_digest TEXT,aux_path TEXT,state TEXT);").unwrap();
        db
    }
    #[test]
    fn bidirectional_move_create_arms_and_retires_only_exact_journal_baseline_transaction(){
        let tmp=tempfile::tempdir().unwrap();let path=tmp.path().join("owned.db");
        let db=bidir_fixture(&path);let e=desired();let mut w=witness(&e);w.prior_observation="{\"exists\":false}".into();
        let id=model::new_id();
        // No matching journal, no invented compatibility pending or MOVE marker.
        assert!(begin_bidirectional(&db,"a",&id,"PUSH_CREATE",None,None,&e,&w).is_err());
        assert!(!db.query_row("SELECT EXISTS(SELECT 1 FROM client_pending)",[],|r|r.get::<_,bool>(0)).unwrap());
        gate(&db).unwrap();
        db.execute("INSERT INTO direct_bidirectional_journal_v1 VALUES(?1,'a','PUSH_CREATE',NULL,NULL,?2,?3,NULL,'PENDING')",params![&id,e.size as i64,&e.hash]).unwrap();
        assert!(begin_bidirectional(&db,"a",&id,"RENAME_TO_REMOTE",Some("other"),None,&e,&w).is_err());
        assert!(!db.query_row("SELECT EXISTS(SELECT 1 FROM client_pending)",[],|r|r.get::<_,bool>(0)).unwrap());
        let attempt=begin_bidirectional(&db,"a",&id,"PUSH_CREATE",None,None,&e,&w).unwrap();
        assert!(db.query_row("SELECT EXISTS(SELECT 1 FROM client_pending WHERE path='a')",[],|r|r.get::<_,bool>(0)).unwrap());
        assert!(gate(&db).is_err());
        {let t=db.unchecked_transaction().unwrap();assert!(attempt.retire(&t).is_err());}
        let apply=|t:&Transaction<'_>|{
            attempt.verify_before_commit(t).unwrap();
            t.execute("INSERT INTO direct_files VALUES('a',1,?1,'stamp')",[serde_json::to_string(&e.wire()).unwrap()]).unwrap();
            t.execute("INSERT INTO direct_bidirectional_baseline_v1 VALUES('a','file',?1,?2)",params![e.size as i64,&e.hash]).unwrap();
            t.execute("INSERT INTO direct_dirty VALUES(1)",[]).unwrap();
            t.execute("DELETE FROM client_pending WHERE path='a'",[]).unwrap();
            t.execute("UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id=?1",[&id]).unwrap();
            attempt.retire(t).unwrap();
        };
        {let t=db.unchecked_transaction().unwrap();apply(&t);t.rollback().unwrap();}
        assert!(gate(&db).is_err());
        {let t=db.unchecked_transaction().unwrap();apply(&t);t.commit().unwrap();}
        gate(&db).unwrap();
    }
    #[test]
    fn bidirectional_move_create_refuses_occupied_or_unknown_prior_and_preserves_journal(){
        let tmp=tempfile::tempdir().unwrap();let db=bidir_fixture(&tmp.path().join("owned.db"));
        let e=desired();let mut w=witness(&e);let id=model::new_id();
        db.execute("INSERT INTO direct_bidirectional_journal_v1 VALUES(?1,'a','PUSH_CREATE',NULL,NULL,?2,?3,NULL,'PENDING')",params![&id,e.size as i64,&e.hash]).unwrap();
        assert!(begin_bidirectional(&db,"a",&id,"PUSH_CREATE",None,None,&e,&w).is_err());
        w.prior_observation="{\"exists\":true}".into();
        assert!(begin_bidirectional(&db,"a",&id,"PUSH_CREATE",None,None,&e,&w).is_err());
        let old=Identity{size:3,digest:model::digest(b"old")};
        w.prior_observation="{\"exists\":false}".into();
        assert!(begin_bidirectional(&db,"a",&id,"PUSH_CREATE",None,Some(&old),&e,&w).is_err());
        assert!(!db.query_row("SELECT EXISTS(SELECT 1 FROM client_pending)",[],|r|r.get::<_,bool>(0)).unwrap());
        assert_eq!(db.query_row("SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",[&id],|r|r.get::<_,String>(0)).unwrap(),"PENDING");
        gate(&db).unwrap();
    }
    #[test]
    fn move_unknown_persists_across_reopen_and_pending_loss(){
        let tmp=tempfile::tempdir().unwrap();let path=tmp.path().join("owned.db");let db=fixture(&path);gate(&db).unwrap();
        let e=desired();let _=begin(&db,"a",&Entry::default(),&e,&witness(&e)).unwrap();drop(db);
        let db=Connection::open(&path).unwrap();assert!(gate(&db).is_err());
        db.execute("DELETE FROM client_pending",[]).unwrap();assert!(gate(&db).is_err());
        db.execute("DELETE FROM meta WHERE key=?1",[MARKER]).unwrap();assert!(gate(&db).is_err());
    }
    #[test]
    fn move_gate_rejects_foreign_empty_schema_and_triggers(){
        let tmp=tempfile::tempdir().unwrap();let db=fixture(&tmp.path().join("owned.db"));gate(&db).unwrap();
        db.execute_batch("CREATE TABLE direct_webdav_move_v1(id TEXT);").unwrap();
        assert!(gate(&db).unwrap_err().downcast_ref::<Hold>().is_some());
        db.execute_batch("DROP TABLE direct_webdav_move_v1;").unwrap();
        db.execute_batch(DDL).unwrap();gate(&db).unwrap();
        db.execute_batch("CREATE TRIGGER foreign_attempt AFTER INSERT ON direct_webdav_move_v1 BEGIN DELETE FROM client_pending; END;").unwrap();
        assert!(gate(&db).unwrap_err().downcast_ref::<Hold>().is_some());
        db.execute_batch("DROP TRIGGER foreign_attempt; DROP TABLE direct_webdav_move_v1; CREATE TRIGGER foreign_marker AFTER INSERT ON meta BEGIN DELETE FROM client_pending; END;").unwrap();
        gate(&db).unwrap(); // legacy no-table startup is unchanged
        let e=desired();assert!(begin(&db,"a",&Entry::default(),&e,&witness(&e)).err().unwrap().downcast_ref::<Hold>().is_some());
    }
    #[test]
    fn move_confirmed_retires_only_in_matching_baseline_transaction(){
        let tmp=tempfile::tempdir().unwrap();let db=fixture(&tmp.path().join("owned.db"));let e=desired();
        let a=begin(&db,"a",&Entry::default(),&e,&witness(&e)).unwrap();
        {let t=db.unchecked_transaction().unwrap();assert!(a.retire(&t).is_err());}
        assert!(gate(&db).is_err());
        let apply=|t:&Transaction<'_>|{a.verify_before_commit(t).unwrap();t.execute("INSERT INTO direct_files VALUES('a',1,?1,'stamp')",[serde_json::to_string(&e.wire()).unwrap()]).unwrap();t.execute("INSERT INTO direct_dirty VALUES(1)",[]).unwrap();t.execute("DELETE FROM client_pending",[]).unwrap();a.retire(t).unwrap();};
        {let t=db.unchecked_transaction().unwrap();apply(&t);t.rollback().unwrap();}assert!(gate(&db).is_err());
        {let t=db.unchecked_transaction().unwrap();apply(&t);t.commit().unwrap();}gate(&db).unwrap();
    }
    #[test]
    fn move_pre_update_compare_refuses_changed_old_baseline(){
        let tmp=tempfile::tempdir().unwrap();let db=fixture(&tmp.path().join("owned.db"));let e=desired();
        let a=begin(&db,"a",&Entry::default(),&e,&witness(&e)).unwrap();
        db.execute("INSERT INTO direct_files VALUES('a',1,'different original','stamp')",[]).unwrap();
        {let t=db.unchecked_transaction().unwrap();assert!(a.verify_before_commit(&t).is_err());}
        assert!(gate(&db).is_err());
    }

    #[test]
    fn webdav_wire_transform_oneway_and_bidir_retire_against_plaintext_baseline(){
        let plain=Entry{kind:"file".into(),size:21,hash:model::digest(b"hello plaintext world"),..Default::default()};
        let wire=Entry{kind:"file".into(),size:11,hash:model::digest(b"cscomp-wire"),..Default::default()};
        let mut w=witness(&wire);
        w.prior_observation="{\"exists\":false}".into();
        // One-way transform
        {
            let tmp=tempfile::tempdir().unwrap();
            let db=fixture(&tmp.path().join("oneway.db"));
            let a=begin_with_wire(&db,"a",&Entry::default(),&plain,&wire,&w).unwrap();
            assert!(gate(&db).is_err());
            let t=db.unchecked_transaction().unwrap();
            a.verify_before_commit(&t).unwrap();
            t.execute("INSERT INTO direct_files VALUES('a',1,?1,'stamp')",[serde_json::to_string(&plain.wire()).unwrap()]).unwrap();
            t.execute("INSERT INTO direct_dirty VALUES(1)",[]).unwrap();
            t.execute("DELETE FROM client_pending WHERE path='a'",[]).unwrap();
            a.retire(&t).unwrap();
            t.commit().unwrap();
            gate(&db).unwrap();
        }
        // Bidirectional transform
        {
            let tmp=tempfile::tempdir().unwrap();
            let db=bidir_fixture(&tmp.path().join("bidir.db"));
            let id=model::new_id();
            db.execute("INSERT INTO direct_bidirectional_journal_v1 VALUES(?1,'a','PUSH_CREATE',NULL,NULL,?2,?3,NULL,'PENDING')",params![&id,plain.size as i64,&plain.hash]).unwrap();
            let a=begin_bidirectional_with_wire(&db,"a",&id,"PUSH_CREATE",None,None,&plain,&wire,&w).unwrap();
            assert!(gate(&db).is_err());
            let t=db.unchecked_transaction().unwrap();
            a.verify_before_commit(&t).unwrap();
            t.execute("INSERT INTO direct_files VALUES('a',1,?1,'stamp')",[serde_json::to_string(&plain.wire()).unwrap()]).unwrap();
            t.execute("INSERT INTO direct_bidirectional_baseline_v1 VALUES('a','file',?1,?2)",params![plain.size as i64,&plain.hash]).unwrap();
            t.execute("INSERT INTO direct_dirty VALUES(1)",[]).unwrap();
            t.execute("DELETE FROM client_pending WHERE path='a'",[]).unwrap();
            t.execute("UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id=?1",[&id]).unwrap();
            a.retire(&t).unwrap();
            t.commit().unwrap();
            gate(&db).unwrap();
        }
    }
}
