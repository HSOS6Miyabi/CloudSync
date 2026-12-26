//! Durable, Direct-only file MOVE witness. An unresolved dispatch cannot be
//! inferred safe from a 503, an existing stage, an ETag or matching bytes.
use anyhow::{ensure,Result};
use rusqlite::{params,Connection,OptionalExtension,Transaction};
use crate::{model::{self,Entry},remote_store::DirectWebdavMoveWitness};

const TABLE:&str="direct_webdav_move_v1";
const MARKER:&str="direct_webdav_move_required_v1";
const HOLD:&str="Direct WebDAV MOVE outcome unresolved; protective conflict requires qualified recovery; preserve local and remote versions";

// This holds only the affected Direct workspace, before any ordinary scan,
// pending deletion or pre-shard write. Other workspaces and providers never
// create this table/marker. A provider switch cannot erase a held attempt.
pub(super) fn gate(db:&Connection)->Result<()> {
    let marker:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key=?1 COLLATE NOCASE)",[MARKER],|r|r.get(0))?;
    let shadow:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name=?1 COLLATE NOCASE)",[TABLE],|r|r.get(0))?;
    ensure!(!marker&&!shadow,"{HOLD}");
    let table:Option<String>=db.query_row("SELECT type FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE",[TABLE],|r|r.get(0)).optional()?;
    if let Some(kind)=table{
        ensure!(kind=="table","{HOLD}");
        let pending:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_webdav_move_v1)",[],|r|r.get(0))?;
        ensure!(!pending,"{HOLD}");
    }
    Ok(())
}

pub(super) struct Attempt{id:String,path:String}
pub(super) fn begin(db:&Connection,path:&str,old:&Entry,desired:&Entry,witness:&DirectWebdavMoveWitness)->Result<Attempt>{
    gate(db)?;
    ensure!(model::valid_path(path)&&witness.target==format!("files/{path}")&&desired.kind=="file"&&desired.valid()&&desired.size==witness.size&&desired.hash==witness.digest,"invalid Direct WebDAV MOVE witness");
    ensure!(db.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0))?>=2,"Direct WebDAV MOVE witness requires durable SQLite synchronization");
    // Index::open establishes WAL + FULL. No transaction spans the network.
    let tx=db.unchecked_transaction()?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS main.direct_webdav_move_v1(
        id TEXT PRIMARY KEY,path TEXT NOT NULL UNIQUE,epoch TEXT NOT NULL,destination TEXT NOT NULL,
        old_entry TEXT,old_stamp TEXT,desired_entry TEXT NOT NULL,stage TEXT NOT NULL,
        stage_digest TEXT NOT NULL,stage_size TEXT NOT NULL,stage_strong_etag TEXT,
        prior_observation TEXT NOT NULL,phase TEXT NOT NULL CHECK(phase='dispatch_uncertain')) WITHOUT ROWID")?;
    let epoch:String=tx.query_row("SELECT value FROM main.meta WHERE key='epoch'",[],|r|r.get(0))?;
    let destination:String=tx.query_row("SELECT value FROM main.meta WHERE key='direct_destination'",[],|r|r.get(0))?;
    let prior:Option<(String,String)>=tx.query_row("SELECT entry,stamp FROM main.direct_files WHERE path=?1",[path],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let actual_old:Entry=prior.as_ref().map(|(e,_)|serde_json::from_str(e)).transpose()?.unwrap_or_default();
    ensure!(serde_json::to_string(&actual_old.wire())?==serde_json::to_string(&old.wire())?,"Direct WebDAV original baseline changed");
    ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM main.client_pending WHERE path=?1)",[path],|r|r.get::<_,bool>(0))?,"Direct WebDAV publication missing pending path");
    let (old_entry,old_stamp)=prior.map_or((None,None),|(e,s)|(Some(e),Some(s)));
    let id=model::new_id();
    tx.execute("INSERT INTO main.direct_webdav_move_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'dispatch_uncertain')",params![&id,path,epoch,destination,old_entry,old_stamp,serde_json::to_string(&desired.wire())?,&witness.stage,&witness.digest,witness.size.to_string(),&witness.stage_strong_etag,&witness.prior_observation])?;
    tx.execute("INSERT INTO main.meta VALUES(?1,?2)",params![MARKER,&id])?;
    tx.commit()?;
    Ok(Attempt{id,path:path.to_owned()})
}
impl Attempt{
    pub(super) fn verify_before_commit(&self,tx:&Transaction<'_>)->Result<()>{
        let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.direct_webdav_move_v1 WHERE id=?1 AND path=?2 AND phase='dispatch_uncertain' AND epoch=(SELECT value FROM main.meta WHERE key='epoch') AND destination=(SELECT value FROM main.meta WHERE key='direct_destination') AND old_entry IS (SELECT entry FROM main.direct_files WHERE path=?2) AND old_stamp IS (SELECT stamp FROM main.direct_files WHERE path=?2) AND EXISTS(SELECT 1 FROM main.client_pending WHERE path=?2) AND EXISTS(SELECT 1 FROM main.meta WHERE key=?3 AND value=?1))",params![&self.id,&self.path,MARKER],|r|r.get(0))?;
        ensure!(matches,"Direct WebDAV MOVE original baseline or marker changed; preserve witness");
        Ok(())
    }
    // Confirmed publication only. The existing atomic baseline transaction
    // must establish exact desired entry, dirty shard and cleared pending row.
    // No recovery/clear API is exposed for an unresolved dispatch.
    pub(super) fn retire(&self,tx:&Transaction<'_>)->Result<()>{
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
    #[test]
    fn move_unknown_persists_across_reopen_and_pending_loss(){
        let tmp=tempfile::tempdir().unwrap();let path=tmp.path().join("owned.db");let db=fixture(&path);gate(&db).unwrap();
        let e=desired();let _=begin(&db,"a",&Entry::default(),&e,&witness(&e)).unwrap();drop(db);
        let db=Connection::open(&path).unwrap();assert!(gate(&db).is_err());
        db.execute("DELETE FROM client_pending",[]).unwrap();assert!(gate(&db).is_err());
        db.execute("DELETE FROM meta WHERE key=?1",[MARKER]).unwrap();assert!(gate(&db).is_err());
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
}
