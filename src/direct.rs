//! Client-owned, one-way file synchronization with sharded remote SQLite indexes.
use crate::{clientdb,exclusions::Rules,index::Index,journal,model::{self,Entry,Workspace},observer::Scan,remote_store::{Config,Stat,Store}};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension};
use std::{fs::{self,File},io::{Read,Write},path::Path,time::Duration};

const OWNER:&str=".cloudsync-direct/owner.json";
const PAGE:i64=256;

pub struct Direct{w:Workspace,db:Index,store:Store,owner:Vec<u8>,check_remote:bool,delete_remote:bool}
impl Direct{
    pub fn open(root:&Path,state:&Path,config:&Config,initialize:bool,check_remote:bool,delete_remote:bool)->Result<Self>{
        let w=Workspace::open(root,state)?;
        let store=config.open()?;
        store.check_disjoint(&w.root,&w.state)?;
        let db=Index::open(&w.state.join("direct.db"),&w.root)?;
        db.db.execute_batch("
            CREATE TABLE IF NOT EXISTS direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS direct_shard ON direct_files(shard,path);
            CREATE TABLE IF NOT EXISTS direct_dirty(shard INTEGER PRIMARY KEY);
        ")?;
        let fingerprint=config.fingerprint()?;
        let existing:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='direct_storage'",[],|r|r.get(0)).optional()?;
        let destination=config.destination_fingerprint()?;
        let bound:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0)).optional()?;
        ensure!(bound.as_deref().is_none_or(|x|x==destination),"state belongs to different storage");
        // A legacy index can adopt new credentials only after the remote owner
        // record below matches its existing workspace ID. It cannot initialize
        // another destination using an existing index.
        let owner=serde_json::to_vec(&serde_json::json!({"version":1,"workspace":db.epoch()?}))?;
        let _writer=store.lock(".cloudsync-direct/write.lock")?;
        if store.stat(OWNER)?.is_none(){
            ensure!(initialize&&existing.is_none(),"destination is not initialized; use --initialize for an empty storage root");
            ensure!(store.list("")?.iter().all(|p|p==".cloudsync-direct")&&store.list(".cloudsync-direct")?.iter().all(|p|p==".cloudsync-direct/write.lock"),"initialization requires an empty storage root");
            store.put_bytes(OWNER,&owner)?;
        }
        ensure!(store.read_all(OWNER)?==owner,"storage is owned by another synchronization instance");
        let binding=db.db.unchecked_transaction()?;
        binding.execute("INSERT INTO meta VALUES('direct_storage',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[fingerprint])?;
        binding.execute("INSERT OR IGNORE INTO meta VALUES('direct_destination',?1)",[destination])?;
        binding.commit()?;
        Ok(Self{w,db,store,owner,check_remote,delete_remote})
    }
    fn remote_path(p:&str)->String{format!("files/{p}")}
    fn publish_indexes(&self)->Result<()>{
        let shards:Vec<i64>=self.db.db.prepare("SELECT shard FROM direct_dirty ORDER BY shard")?.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
        for shard in shards{
            let tmp=tempfile::NamedTempFile::new_in(&self.w.work)?;
            {
                let mut db=Connection::open(tmp.path())?;
                db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;CREATE TABLE files(path TEXT PRIMARY KEY,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
                let t=db.transaction()?;
                t.execute("INSERT INTO metadata VALUES('owner',?1)",[std::str::from_utf8(&self.owner)?])?;
                {
                    let mut src=self.db.db.prepare_cached("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path")?;
                    let mut rows=src.query([shard])?;
                    let mut dst=t.prepare_cached("INSERT INTO files VALUES(?1,?2,?3)")?;
                    while let Some(r)=rows.next()?{dst.execute(params![r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?])?;}
                }
                t.commit()?;
            }
            self.store.publish(&format!(".cloudsync-direct/index/{shard:02x}.sqlite"),tmp.path())?;
            self.db.db.execute("DELETE FROM direct_dirty WHERE shard=?1",[shard])?;
        }
        Ok(())
    }
    fn verify_remote(&self)->Result<()>{
        let mut q=self.db.db.prepare("SELECT path,stamp FROM direct_files WHERE json_extract(entry,'$.kind')='file' ORDER BY path")?;
        let mut rows=q.query([])?;
        while let Some(r)=rows.next()?{
            let p:String=r.get(0)?;let old:Stat=serde_json::from_str(&r.get::<_,String>(1)?)?;
            ensure!(old.modified.is_some(),"remote backend does not expose file mtime");
            ensure!(self.store.stat(&Self::remote_path(&p))?.as_ref()==Some(&old),"remote file changed externally: {p}");
        }
        Ok(())
    }
    fn verified_source(&self,p:&str,e:&Entry)->Result<tempfile::NamedTempFile>{
        let mut f=File::open(self.w.path(p)?)?;
        let mut tmp=tempfile::NamedTempFile::new_in(&self.w.work)?;
        let mut h=blake3::Hasher::new();let mut size=0u64;
        let mut b=vec![0;1024*1024];
        loop{let n=f.read(&mut b)?;if n==0{break}h.update(&b[..n]);tmp.write_all(&b[..n])?;size+=n as u64;}
        ensure!(size==e.size&&h.finalize().to_hex().as_str()==e.hash,"local file changed during copy: {p}");
        tmp.flush()?;Ok(tmp)
    }
    fn apply(&self,p:&str,e:&Entry,old:&Entry)->Result<()>{
        let dest=Self::remote_path(p);
        // Directory type replacement is intentionally refused unless the old
        // directory is explicitly cleared by the administrator.
        if old.exists()&&e.exists(){ensure!(old.kind==e.kind,"remote path type changed: {p}");}
        let stamp=if e.kind=="file"{
            if !old.same(e){
                let src=self.verified_source(p,e)?;
                self.store.publish(&dest,src.path())?;
            }
            let s=self.store.stat(&dest)?.context("uploaded file missing")?;
            ensure!(s.file&&s.size==e.size,"uploaded file length mismatch");
            s
        }else if e.kind=="dir"{
            self.store.mkdir(&dest)?;
            Stat{file:false,size:0,modified:None}
        }else{
            if self.delete_remote&&old.kind=="file"{self.store.delete_file(&dest)?;}
            if !self.delete_remote||old.kind=="dir"{
                self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
                return Ok(())
            }
            Stat{file:false,size:0,modified:None}
        };
        let shard=model::prefix(p) as i64;
        let t=self.db.db.unchecked_transaction()?;
        if e.exists(){
            t.execute("INSERT INTO direct_files VALUES(?1,?2,?3,?4) ON CONFLICT(path) DO UPDATE SET entry=excluded.entry,stamp=excluded.stamp",params![p,shard,serde_json::to_string(&e.wire())?,serde_json::to_string(&stamp)?])?;
        }else{t.execute("DELETE FROM direct_files WHERE path=?1",[p])?;}
        t.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)",[shard])?;
        t.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
        t.commit()?;
        Ok(())
    }
    pub fn sync(&mut self,force:bool)->Result<()>{
        println!("SYNC START");
        self.w.verify()?;
        let _writer=self.store.lock(".cloudsync-direct/write.lock")?;
        ensure!(self.store.read_all(OWNER)?==self.owner,"remote destination changed");
        self.publish_indexes()?;
        if self.check_remote{self.verify_remote()?;}
        let rules=Rules::read(&self.w.state)?;
        let changed=clientdb::configure_rules(&self.db,&rules)?;
        let (mode,cursor)=journal::plan_client(&self.w,&self.db,Scan::Full(force||changed),!force&&!changed)?;
        clientdb::observe_filtered(&self.w,&self.db,mode,&rules)?;
        journal::save(&self.db,cursor.as_ref())?;
        if changed{clientdb::finish_rules_scan(&self.db)?;}
        if self.delete_remote{
            self.db.db.execute("INSERT OR IGNORE INTO client_pending SELECT path FROM direct_files WHERE NOT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=direct_files.path)",[])?;
        }
        loop{
            let mut q=self.db.db.prepare_cached("SELECT p.path,l.entry,r.entry FROM client_pending p LEFT JOIN client_entries l ON l.scope=2 AND l.path=p.path LEFT JOIN direct_files r ON r.path=p.path ORDER BY p.path LIMIT ?1")?;
            let rows=q.query_map([PAGE],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            drop(q);
            if rows.is_empty(){break;}
            for(p,l,r)in rows{
                if rules.excludes(&p){
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;continue;
                }
                let l:Entry=l.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default();
                let r:Entry=r.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default();
                if l.same(&r){
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;continue;
                }
                self.apply(&p,&l,&r)?;
            }
        }
        self.publish_indexes()?;
        let (files,bytes):(u64,u64)=self.db.db.query_row("SELECT COUNT(*),COALESCE(SUM(CAST(json_extract(entry,'$.size') AS INTEGER)),0) FROM direct_files WHERE json_extract(entry,'$.kind')='file'",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        println!("SYNC SUMMARY {}",serde_json::json!({"files":files,"bytes":bytes}));
        Ok(())
    }
    pub fn run(&mut self,interval:Duration)->Result<()>{
        ensure!(!interval.is_zero(),"invalid interval");
        let mut last=std::time::Instant::now();
        loop{
            let stop=self.w.state.join("stop.request");
            if stop.exists(){fs::remove_file(&stop)?;return Ok(())}
            if !crate::client::pause_active(&self.w.state.join("pause.request"))?{
                let force=last.elapsed()>=Duration::from_secs(900);
                match self.sync(force){
                    Ok(())=>{if force{last=std::time::Instant::now();}println!("SYNC OK");}
                    Err(e)=>eprintln!("SYNC ERROR: {e:#}"),
                }
            }
            let deadline=std::time::Instant::now()+interval.min(Duration::from_secs(3600));
            while std::time::Instant::now()<deadline&&!self.w.state.join("stop.request").exists()&&!self.w.state.join("sync.request").exists(){
                std::thread::sleep(Duration::from_millis(250));
            }
            let _=fs::remove_file(self.w.state.join("sync.request"));
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn direct_local_copy_index_resume_and_exclusions(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();fs::write(root.join("a"),b"old").unwrap();fs::write(root.join("temp.tmp"),b"temporary").unwrap();
        let config=Config{backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().unwrap().into())]),credentials:Default::default()};
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"old");assert!(!remote.join("files/temp.tmp").exists());
        let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("a")));
        let c=Connection::open(&shard).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM files",[],|r|r.get::<_,u64>(0)).unwrap(),1);drop(c);
        fs::write(root.join("a"),b"new").unwrap();drop(d);
        let mut d=Direct::open(&root,&state,&config,false,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"new");
        fs::remove_file(root.join("a")).unwrap();d.sync(true).unwrap();assert!(!remote.join("files/a").exists());
        fs::write(root.join("b"),b"keep").unwrap();d.sync(true).unwrap();
        drop(d);
        let mut d=Direct::open(&root,&state,&config,false,true,false).unwrap();
        fs::write(remote.join("files/b"),b"external edit").unwrap();
        assert!(d.sync(true).is_err());assert_eq!(fs::read(remote.join("files/b")).unwrap(),b"external edit");
    }
    #[test]
    fn direct_destination_binding_survives_configuration_changes(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();
        let mut config=Config{backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().unwrap().into())]),credentials:Default::default()};
        let d=Direct::open(&root,&state,&config,true,false,false).unwrap();
        d.db.db.execute("DELETE FROM meta WHERE key='direct_destination'",[]).unwrap();drop(d);
        config.options.insert("extra".into(),"changed".into());
        let d=Direct::open(&root,&state,&config,false,false,false).unwrap();drop(d);
        config.options.insert("extra".into(),"changed-again".into());
        let d=Direct::open(&root,&state,&config,false,false,false).unwrap();drop(d);
        let other=t.path().join("other");
        config.options.insert("root".into(),other.to_str().unwrap().into());
        assert!(Direct::open(&root,&state,&config,true,false,false).is_err());
        assert!(!other.join(OWNER).exists());
    }

}
