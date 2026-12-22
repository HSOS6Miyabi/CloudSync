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
        let type_changed=old.exists()&&e.exists()&&old.kind!=e.kind;
        // A type replacement removes the old remote entry only when deletion
        // propagation is explicitly enabled; otherwise the administrator must
        // resolve the existing remote path first.
        if type_changed{ensure!(self.delete_remote,"remote path type changed: {p}");}
        let stamp=if e.kind=="file"{
            if type_changed&&old.kind=="file"{self.store.delete_file(&dest)?;}
            if type_changed&&old.kind=="dir"{self.store.delete_dir(&dest)?;}
            if !old.same(e){
                let src=self.verified_source(p,e)?;
                self.store.publish(&dest,src.path())?;
            }
            let s=self.store.stat(&dest)?.context("uploaded file missing")?;
            ensure!(s.file&&s.size==e.size,"uploaded file length mismatch");
            s
        }else if e.kind=="dir"{
            if type_changed&&old.kind=="file"{self.store.delete_file(&dest)?;}
            self.store.mkdir(&dest)?;
            Stat{file:false,size:0,modified:None}
        }else{
            if old.exists(){
                if !self.delete_remote{
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
                    return Ok(())
                }
                match old.kind.as_str(){
                    "file"=>self.store.delete_file(&dest)?,
                    "dir"=>self.store.delete_dir(&dest)?,
                    _=>anyhow::bail!("invalid direct baseline entry kind: {p}"),
                }
            }
            Stat{file:false,size:0,modified:None}
        };
        let shard=model::prefix(p) as i64;
        // Removing or replacing a baseline directory removes every baseline row
        // below it too; their remote objects were just removed recursively.
        let clear_subtree=self.delete_remote&&old.kind=="dir"&&old.kind!=e.kind;
        let t=self.db.db.unchecked_transaction()?;
        if clear_subtree{
            let lo=format!("{p}/");let hi=format!("{p}0");
            t.execute("INSERT OR IGNORE INTO direct_dirty SELECT DISTINCT shard FROM direct_files WHERE path>=?1 AND path<?2",[&lo,&hi])?;
            t.execute("DELETE FROM direct_files WHERE path>=?1 AND path<?2",[&lo,&hi])?;
            t.execute("DELETE FROM client_pending WHERE path>=?1 AND path<?2",[&lo,&hi])?;
        }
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
            // Excluded paths retain their remote and baseline versions, so do
            // not requeue them on every pass just to clear them again.
            self.db.db.execute("INSERT OR IGNORE INTO client_pending SELECT path FROM direct_files WHERE NOT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=direct_files.path) AND NOT cloudsync_excluded(direct_files.path)",[])?;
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
        let pause=self.w.state.join("pause.request");
        let mut paused=false;
        loop{
            let stop=self.w.state.join("stop.request");
            if stop.exists(){fs::remove_file(&stop)?;return Ok(())}
            let active_pause=crate::client::pause_active(&pause)?;
            if active_pause!=paused{println!("{}",if active_pause{"SYNC PAUSED"}else{"SYNC RESUMED"});paused=active_pause;}
            if !paused{
                let force=last.elapsed()>=Duration::from_secs(900);
                match self.sync(force){
                    Ok(())=>{if force{last=std::time::Instant::now();}println!("SYNC OK");}
                    Err(e)=>eprintln!("SYNC ERROR: {e:#}"),
                }
            }
            let deadline=std::time::Instant::now()+interval.min(Duration::from_secs(3600));
            while std::time::Instant::now()<deadline&&!self.w.state.join("stop.request").exists()&&!self.w.state.join("sync.request").exists(){
                if crate::client::pause_active(&pause)?!=paused{break;}
                std::thread::sleep(Duration::from_millis(250));
            }
            let _=fs::remove_file(self.w.state.join("sync.request"));
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn local_config(remote:&Path)->Config{
        Config{backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().unwrap().into())]),credentials:Default::default()}
    }
    fn baseline_paths(d:&Direct)->Vec<String>{
        d.db.db.prepare("SELECT path FROM direct_files ORDER BY path").unwrap().query_map([],|r|r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }
    fn pending_count(d:&Direct)->u64{
        d.db.db.query_row("SELECT COUNT(*) FROM client_pending",[],|r|r.get(0)).unwrap()
    }
    fn remote_index_paths(remote:&Path)->Vec<String>{
        let mut out=Vec::new();
        for entry in fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap(){
            let path=entry.unwrap().path();
            if path.extension().and_then(|x|x.to_str())!=Some("sqlite"){continue;}
            let c=Connection::open(path).unwrap();
            out.extend(c.prepare("SELECT path FROM files ORDER BY path").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().map(|r|r.unwrap()));
        }
        out.sort();out
    }
    fn directory_tree(root:&Path){
        for p in ["dir/sub/deeper","dir2","keep"]{fs::create_dir_all(root.join(p)).unwrap();}
        fs::write(root.join("dir/a.txt"),b"a").unwrap();
        fs::write(root.join("dir/sub/b.txt"),b"b").unwrap();
        fs::write(root.join("dir/sub/deeper/c.txt"),b"c").unwrap();
        fs::write(root.join("dir2/sibling.txt"),b"sibling").unwrap();
        fs::write(root.join("keep/kept.txt"),b"kept").unwrap();
    }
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
    #[test]
    fn direct_delete_remote_removes_directory_tree_and_baseline_rows(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        directory_tree(&root);
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir/sub/deeper/c.txt")).unwrap(),b"c");
        assert_eq!(fs::read(remote.join("files/dir2/sibling.txt")).unwrap(),b"sibling");
        let before=baseline_paths(&d);
        for p in ["dir","dir/a.txt","dir/sub","dir/sub/b.txt","dir/sub/deeper","dir/sub/deeper/c.txt","dir2/sibling.txt","keep/kept.txt"]{assert!(before.contains(&p.to_string()),"missing baseline {p}");}
        fs::remove_dir_all(root.join("dir")).unwrap();
        d.sync(true).unwrap();
        for p in ["files/dir","files/dir/sub","files/dir/sub/deeper","files/dir/a.txt","files/dir/sub/b.txt","files/dir/sub/deeper/c.txt"]{
            assert!(!remote.join(p).exists(),"leftover remote path {p}");
        }
        assert_eq!(fs::read(remote.join("files/dir2/sibling.txt")).unwrap(),b"sibling");
        assert_eq!(fs::read(remote.join("files/keep/kept.txt")).unwrap(),b"kept");
        let after=baseline_paths(&d);
        assert!(after.iter().all(|p|p!="dir"&&!p.starts_with("dir/")),"stale baseline rows: {after:?}");
        assert_eq!(after,vec!["dir2","dir2/sibling.txt","keep","keep/kept.txt"]);
        assert_eq!(pending_count(&d),0);
        let indexed=remote_index_paths(&remote);
        assert!(indexed.iter().all(|p|p!="dir"&&!p.starts_with("dir/")),"stale remote index rows: {indexed:?}");
        assert!(indexed.iter().any(|p|p=="dir2/sibling.txt"));
        assert!(indexed.iter().any(|p|p=="keep/kept.txt"));
        // A second pass must neither resurrect pending rows nor recreate paths.
        d.sync(true).unwrap();
        assert_eq!(baseline_paths(&d),after);
        assert_eq!(pending_count(&d),0);
        assert!(!remote.join("files/dir").exists());
        // Unrelated stale pending rows are still drained.
        d.db.db.execute("INSERT OR IGNORE INTO client_pending VALUES('ghost')",[]).unwrap();
        d.sync(true).unwrap();
        assert_eq!(pending_count(&d),0);
        assert_eq!(baseline_paths(&d),after);
    }
    #[test]
    fn direct_without_delete_remote_retains_directory_baseline_and_pending_clean(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        directory_tree(&root);
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,false).unwrap();d.sync(true).unwrap();
        let before=baseline_paths(&d);
        fs::remove_dir_all(root.join("dir")).unwrap();
        d.sync(true).unwrap();
        for p in ["files/dir","files/dir/sub","files/dir/sub/deeper"]{assert!(remote.join(p).is_dir(),"remote directory {p} was removed");}
        assert_eq!(fs::read(remote.join("files/dir/sub/deeper/c.txt")).unwrap(),b"c");
        assert_eq!(baseline_paths(&d),before);
        assert_eq!(pending_count(&d),0);
        assert!(remote_index_paths(&remote).iter().any(|p|p=="dir/sub/deeper/c.txt"));
        // Repeating the scan keeps retaining the remote versions without a stuck queue.
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir/a.txt")).unwrap(),b"a");
        assert_eq!(baseline_paths(&d),before);
        assert_eq!(pending_count(&d),0);
    }
    #[test]
    fn direct_delete_remote_replaces_directory_with_file(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        directory_tree(&root);
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        fs::remove_dir_all(root.join("dir")).unwrap();fs::write(root.join("dir"),b"now a file").unwrap();
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir")).unwrap(),b"now a file");
        assert!(!remote.join("files/dir/sub").exists());
        let after=baseline_paths(&d);
        assert!(after.iter().all(|p|p!="dir/sub"&&!p.starts_with("dir/sub/")),"stale child baseline rows: {after:?}");
        assert!(after.iter().any(|p|p=="dir"));
        assert_eq!(pending_count(&d),0);
        assert!(remote_index_paths(&remote).iter().all(|p|p!="dir/sub"&&!p.starts_with("dir/sub/")));
        // Without --delete-remote a type change is still refused before any deletion.
        let root2=t.path().join("root2");let state2=t.path().join("state2");let remote2=t.path().join("remote2");
        directory_tree(&root2);
        let config2=local_config(&remote2);
        let mut d2=Direct::open(&root2,&state2,&config2,true,false,false).unwrap();d2.sync(true).unwrap();
        fs::remove_dir_all(root2.join("dir")).unwrap();fs::write(root2.join("dir"),b"file").unwrap();
        assert!(d2.sync(true).is_err());
        assert!(remote2.join("files/dir/sub/deeper/c.txt").is_file());
        assert!(!remote2.join("files/dir").is_file());
    }

}
