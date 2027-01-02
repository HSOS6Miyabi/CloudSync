//! Persistent two-level Merkle summaries of normalized index records.
use crate::index::Index;
use cloudsync_base::model::*;
use anyhow::{ensure,Result};
use rusqlite::{params,Connection,functions::FunctionFlags};
use serde::{Deserialize,Serialize};
use std::collections::{BTreeMap,BTreeSet};

pub const SERVER:i64=0;
pub const REMOTE:i64=1;
pub const MAX_BRANCHES:usize=32;
pub const MAX_LEAVES:usize=64;
const MAX_RECORDS:usize=8192;
const MAX_BYTES:usize=32*1024*1024;

#[derive(Debug,Serialize,Deserialize)]
pub struct TreeSummary{
    pub epoch:String,pub seq:u64,pub checkpoint:Option<String>,pub branches:BTreeMap<u8,String>,
}
#[derive(Debug,Serialize,Deserialize)]
pub struct BranchRequest{pub epoch:String,pub seq:u64,pub branches:Vec<u8>}
#[derive(Debug,Serialize,Deserialize)]
pub struct LeafRequest{pub epoch:String,pub seq:u64,pub leaves:Vec<u16>}

pub fn leaf(path:&str)->u16{
    let hash=blake3::hash(path.as_bytes());
    u16::from_be_bytes([hash.as_bytes()[0],hash.as_bytes()[1]])
}
pub fn branch(key:u16)->u8{(key>>8) as u8}
pub fn register(db:&Connection)->Result<()>{
    // Pure input-only BLAKE3 mapping used by persistent indexes and triggers.
    db.create_scalar_function("cloudsync_leaf",1,FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC|FunctionFlags::SQLITE_INNOCUOUS,|ctx|{
        Ok(i64::from(leaf(&ctx.get::<String>(0)?)))
    })?;
    Ok(())
}
pub fn init(db:&Connection)->Result<()>{
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS range_leaves(scope INTEGER NOT NULL,leaf INTEGER NOT NULL,hash TEXT NOT NULL,PRIMARY KEY(scope,leaf)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS range_branches(scope INTEGER NOT NULL,branch INTEGER NOT NULL,hash TEXT NOT NULL,PRIMARY KEY(scope,branch)) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS range_dirty(scope INTEGER NOT NULL,leaf INTEGER NOT NULL,PRIMARY KEY(scope,leaf)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS entries_range_leaf ON entries(cloudsync_leaf(path),path);
        CREATE INDEX IF NOT EXISTS client_range_leaf ON client_entries(cloudsync_leaf(path),path) WHERE scope=1;
        CREATE TRIGGER IF NOT EXISTS range_server_insert AFTER INSERT ON entries BEGIN
            INSERT INTO range_dirty VALUES(0,cloudsync_leaf(new.path)) ON CONFLICT DO NOTHING;
        END;
        CREATE TRIGGER IF NOT EXISTS range_server_delete AFTER DELETE ON entries BEGIN
            INSERT INTO range_dirty VALUES(0,cloudsync_leaf(old.path)) ON CONFLICT DO NOTHING;
        END;
        CREATE TRIGGER IF NOT EXISTS range_server_update AFTER UPDATE OF path,entry ON entries BEGIN
            INSERT INTO range_dirty VALUES(0,cloudsync_leaf(old.path)) ON CONFLICT DO NOTHING;
            INSERT INTO range_dirty VALUES(0,cloudsync_leaf(new.path)) ON CONFLICT DO NOTHING;
        END;
        CREATE TRIGGER IF NOT EXISTS range_remote_insert AFTER INSERT ON client_entries WHEN new.scope=1 BEGIN
            INSERT INTO range_dirty VALUES(1,cloudsync_leaf(new.path)) ON CONFLICT DO NOTHING;
        END;
        CREATE TRIGGER IF NOT EXISTS range_remote_delete AFTER DELETE ON client_entries WHEN old.scope=1 BEGIN
            INSERT INTO range_dirty VALUES(1,cloudsync_leaf(old.path)) ON CONFLICT DO NOTHING;
        END;
        CREATE TRIGGER IF NOT EXISTS range_remote_update AFTER UPDATE ON client_entries WHEN old.scope=1 OR new.scope=1 BEGIN
            INSERT INTO range_dirty VALUES(1,cloudsync_leaf(old.path)) ON CONFLICT DO NOTHING;
            INSERT INTO range_dirty VALUES(1,cloudsync_leaf(new.path)) ON CONFLICT DO NOTHING;
        END;
    ")?;
    let initialized:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='range_tree_v1')",[],|r|r.get(0))?;
    if !initialized{
        let t=db.unchecked_transaction()?;
        t.execute_batch("DELETE FROM range_leaves;DELETE FROM range_branches;DELETE FROM range_dirty;
            INSERT OR IGNORE INTO range_dirty SELECT 0,cloudsync_leaf(path) FROM entries;
            INSERT OR IGNORE INTO range_dirty SELECT 1,cloudsync_leaf(path) FROM client_entries WHERE scope=1;
            INSERT INTO meta VALUES('range_tree_v1','1');")?;
        t.commit()?;
    }
    Ok(())
}
fn rows_sql(scope:i64)->Result<&'static str>{
    match scope{
        SERVER=>Ok("SELECT path,entry FROM entries INDEXED BY entries_range_leaf WHERE cloudsync_leaf(path)=?1 ORDER BY path"),
        REMOTE=>Ok("SELECT path,entry FROM client_entries INDEXED BY client_range_leaf WHERE scope=1 AND cloudsync_leaf(path)=?1 ORDER BY path"),
        _=>anyhow::bail!("invalid range scope"),
    }
}
fn add_record(hash:&mut blake3::Hasher,path:&str,entry:&Entry,buf:&mut Vec<u8>)->Result<()>{
    let mut e=entry.wire();e.modified=0;
    buf.clear();
    serde_json::to_writer(&mut *buf,&e)?;
    hash.update(&(path.len() as u64).to_le_bytes());hash.update(path.as_bytes());
    hash.update(&(buf.len() as u64).to_le_bytes());hash.update(buf);Ok(())
}
fn add_leaf(hash:&mut blake3::Hasher,key:u16,digest:&str){
    hash.update(&key.to_be_bytes());hash.update(digest.as_bytes());
}
pub fn branch_hashes(leaves:&BTreeMap<u16,String>)->Result<BTreeMap<u8,String>>{
    let mut groups:BTreeMap<u8,blake3::Hasher>=BTreeMap::new();
    for (&key,hash) in leaves{
        ensure!(valid_hash(hash),"invalid leaf digest");
        add_leaf(groups.entry(branch(key)).or_insert_with(||blake3::Hasher::new_derive_key("CloudSync range branch v1")),key,hash);
    }
    Ok(groups.into_iter().map(|(k,h)|(k,h.finalize().to_hex().to_string())).collect())
}
pub fn leaves(db:&Connection,scope:i64,branches:&[u8])->Result<BTreeMap<u16,String>>{
    ensure!(branches.len()<=MAX_BRANCHES,"too many range branches");
    let mut out=BTreeMap::new();
    let mut q=db.prepare_cached("SELECT leaf,hash FROM range_leaves WHERE scope=?1 AND leaf>=?2 AND leaf<?3 ORDER BY leaf")?;
    for b in branches{
        let lo=i64::from(*b)*256;
        let mut rows=q.query(params![scope,lo,lo+256])?;
        while let Some(r)=rows.next()?{
            let key:u16=r.get(0)?;let hash:String=r.get(1)?;
            ensure!(out.insert(key,hash).is_none(),"duplicate range branch");
        }
    }
    Ok(out)
}
pub fn groups(db:&Connection,scope:i64)->Result<BTreeMap<u8,String>>{
    let mut q=db.prepare_cached("SELECT branch,hash FROM range_branches WHERE scope=?1 ORDER BY branch")?;
    let rows=q.query_map([scope],|r|Ok((r.get::<_,u8>(0)?,r.get::<_,String>(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
// Call within a transaction: the dirty markers, leaf hashes, and branch
// hashes must be committed together.
pub fn refresh(db:&Connection,scope:i64)->Result<usize>{
    let sql=rows_sql(scope)?;
    let dirty:Vec<u16>={
        let mut q=db.prepare_cached("SELECT leaf FROM range_dirty WHERE scope=?1 ORDER BY leaf")?;
        let rows=q.query_map([scope],|r|r.get(0))?;rows.collect::<rusqlite::Result<_>>()?
    };
    // A dense update is read in primary-key order. Grouped index lookups would
    // repeatedly fetch unrelated database pages for a newly populated catalog.
    if dirty.len()>=4096{return refresh_dense(db,scope,&dirty);}
    let mut changed=BTreeSet::new();
    let mut q=db.prepare_cached(sql)?;
    let mut put=db.prepare_cached("INSERT INTO range_leaves VALUES(?1,?2,?3) ON CONFLICT(scope,leaf) DO UPDATE SET hash=excluded.hash")?;
    let mut del=db.prepare_cached("DELETE FROM range_leaves WHERE scope=?1 AND leaf=?2")?;
    let mut json_buf=Vec::with_capacity(256);
    for &key in &dirty{
        let mut rows=q.query([i64::from(key)])?;
        let mut hash=blake3::Hasher::new_derive_key("CloudSync range leaf v1");
        let mut any=false;
        while let Some(r)=rows.next()?{
            let p:String=r.get(0)?;let raw:String=r.get(1)?;
            add_record(&mut hash,&p,&serde_json::from_str(&raw)?,&mut json_buf)?;any=true;
        }
        if any{put.execute(params![scope,i64::from(key),hash.finalize().to_hex().to_string()])?;}
        else{del.execute(params![scope,i64::from(key)])?;}
        changed.insert(branch(key));
    }
    let mut put_branch=db.prepare_cached("INSERT INTO range_branches VALUES(?1,?2,?3) ON CONFLICT(scope,branch) DO UPDATE SET hash=excluded.hash")?;
    let mut del_branch=db.prepare_cached("DELETE FROM range_branches WHERE scope=?1 AND branch=?2")?;
    for key in changed{
        let children=leaves(db,scope,&[key])?;
        if let Some(hash)=branch_hashes(&children)?.get(&key){
            put_branch.execute(params![scope,i64::from(key),hash])?;
        }else{
            del_branch.execute(params![scope,i64::from(key)])?;
        }
    }
    db.prepare_cached("DELETE FROM range_dirty WHERE scope=?1")?.execute([scope])?;
    Ok(dirty.len())
}
fn refresh_dense(db:&Connection,scope:i64,dirty:&[u16])->Result<usize>{
    let mut active=vec![false;65536];
    for &key in dirty{active[usize::from(key)]=true;}
    let mut hashes:Vec<Option<Box<blake3::Hasher>>>=(0..65536).map(|_|None).collect();
    let sql=match scope{
        SERVER=>"SELECT path,entry FROM entries ORDER BY path",
        REMOTE=>"SELECT path,entry FROM client_entries WHERE scope=1 ORDER BY path",
        _=>anyhow::bail!("invalid range scope"),
    };
    {
        let mut query=db.prepare_cached(sql)?;let mut rows=query.query([])?;
        let mut json_buf=Vec::with_capacity(256);
        while let Some(row)=rows.next()?{
            let path:String=row.get(0)?;let key=usize::from(leaf(&path));
            if !active[key]{continue;}
            let raw:String=row.get(1)?;
            let hash=hashes[key].get_or_insert_with(||Box::new(blake3::Hasher::new_derive_key("CloudSync range leaf v1")));
            add_record(hash,&path,&serde_json::from_str(&raw)?,&mut json_buf)?;
        }
    }
    let mut branches=BTreeSet::new();
    {
        let mut put=db.prepare_cached("INSERT INTO range_leaves VALUES(?1,?2,?3) ON CONFLICT(scope,leaf) DO UPDATE SET hash=excluded.hash")?;
        let mut del=db.prepare_cached("DELETE FROM range_leaves WHERE scope=?1 AND leaf=?2")?;
        for &key in dirty{
            if let Some(hash)=hashes[usize::from(key)].take(){
                put.execute(params![scope,i64::from(key),hash.finalize().to_hex().to_string()])?;
            }else{del.execute(params![scope,i64::from(key)])?;}
            branches.insert(branch(key));
        }
    }
    drop(hashes);
    let mut put_branch=db.prepare_cached("INSERT INTO range_branches VALUES(?1,?2,?3) ON CONFLICT(scope,branch) DO UPDATE SET hash=excluded.hash")?;
    let mut del_branch=db.prepare_cached("DELETE FROM range_branches WHERE scope=?1 AND branch=?2")?;
    for key in branches{
        let children=leaves(db,scope,&[key])?;
        if let Some(hash)=branch_hashes(&children)?.get(&key){
            put_branch.execute(params![scope,i64::from(key),hash])?;
        }else{del_branch.execute(params![scope,i64::from(key)])?;}
    }
    db.prepare_cached("DELETE FROM range_dirty WHERE scope=?1")?.execute([scope])?;
    Ok(dirty.len())
}
pub fn summarize(db:&Connection,scope:i64)->Result<BTreeMap<u8,String>>{
    let t=db.unchecked_transaction()?;
    refresh(&t,scope)?;let out=groups(&t,scope)?;
    t.commit()?;Ok(out)
}
fn check_snapshot(db:&Index,epoch:&str,seq:u64)->Result<()>{
    ensure!(db.epoch()?==epoch&&db.seq()?==seq,"range snapshot changed");Ok(())
}
pub fn server_summary(db:&Index)->Result<TreeSummary>{
    let seq=db.seq()?;
    Ok(TreeSummary{epoch:db.epoch()?,seq,checkpoint:db.history_checkpoint(seq)?,branches:summarize(&db.db,SERVER)?})
}
pub fn server_branches(db:&Index,q:&BranchRequest)->Result<BTreeMap<u16,String>>{
    check_snapshot(db,&q.epoch,q.seq)?;
    let t=db.db.unchecked_transaction()?;refresh(&t,SERVER)?;
    let out=leaves(&t,SERVER,&q.branches)?;t.commit()?;Ok(out)
}
// Shared companion never refreshes another owner's persistent range tables.
// When the owner has not yet published its derived summary, return explicit
// unavailability instead of synthesizing authority from stale groups.
fn require_shared_range_ready(db:&Index)->Result<()>{
    if db.db.query_row("SELECT count(*) FROM range_dirty WHERE scope=?1",[SERVER],|r|r.get::<_,i64>(0))?!=0{
        return Err(crate::index::SharedIndexUnavailable.into())
    }
    Ok(())
}
#[doc(hidden)] pub fn server_summary_shared_readonly(db:&Index)->Result<TreeSummary>{
    require_shared_range_ready(db)?;
    let seq=db.seq()?;
    Ok(TreeSummary{epoch:db.epoch()?,seq,checkpoint:db.history_checkpoint(seq)?,branches:groups(&db.db,SERVER)?})
}
#[doc(hidden)] pub fn server_branches_shared_readonly(db:&Index,q:&BranchRequest)->Result<BTreeMap<u16,String>>{
    check_snapshot(db,&q.epoch,q.seq)?;require_shared_range_ready(db)?;
    leaves(&db.db,SERVER,&q.branches)
}
pub fn server_entries(db:&Index,q:&LeafRequest)->Result<Entries>{
    check_snapshot(db,&q.epoch,q.seq)?;
    ensure!(q.leaves.len()<=MAX_LEAVES,"too many range leaves");
    let mut out=Entries::new();let mut bytes=0usize;
    let mut stmt=db.db.prepare_cached(rows_sql(SERVER)?)?;
    for key in &q.leaves{
        let mut rows=stmt.query([i64::from(*key)])?;
        while let Some(r)=rows.next()?{
            let p:String=r.get(0)?;let raw:String=r.get(1)?;
            bytes=bytes.saturating_add(p.len()).saturating_add(raw.len());
            ensure!(out.len()<MAX_RECORDS&&bytes<=MAX_BYTES,"range response exceeds budget");
            ensure!(out.insert(p,serde_json::from_str::<Entry>(&raw)?.wire()).is_none(),"duplicate range leaf");
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn trusted_schema_off_allows_only_pure_index_functions()->Result<()>{
        let t=tempfile::tempdir()?;
        let db=Index::open(&t.path().join("index.db"),t.path())?;
        assert_eq!(db.db.query_row("PRAGMA trusted_schema",[],|r|r.get::<_,i64>(0))?,0);
        let path="Fixture/Entry";
        db.db.execute("INSERT INTO entries(path,entry,bucket) VALUES(?1,?2,?3)",
            params![path,serde_json::to_string(&Entry::directory())?,0i64])?;
        let folded:String=db.db.query_row("SELECT path FROM entries INDEXED BY entries_folded_path WHERE cloudsync_fold(path)=?1",[path.to_lowercase()],|r|r.get(0))?;
        assert_eq!(folded,path);
        let key=i64::from(leaf(path));
        let indexed:String=db.db.query_row("SELECT path FROM entries INDEXED BY entries_range_leaf WHERE cloudsync_leaf(path)=?1",[key],|r|r.get(0))?;
        assert_eq!(indexed,path);
        let dirty:i64=db.db.query_row("SELECT count(*) FROM range_dirty WHERE scope=0 AND leaf=?1",[key],|r|r.get(0))?;
        assert_eq!(dirty,1);
        // Stateful path policy callbacks are deliberately not schema-trusted.
        assert!(db.db.execute_batch("CREATE INDEX forbidden_policy_index ON entries(cloudsync_excluded(path))").is_err());
        Ok(())
    }
    #[test]
    fn range_queries_search_the_expression_index(){
        let temp=tempfile::tempdir().unwrap();
        let db=Index::open(&temp.path().join("index.db"),temp.path()).unwrap();
        for (scope,index) in [(SERVER,"entries_range_leaf"),(REMOTE,"client_range_leaf")]{
            let query=format!("EXPLAIN QUERY PLAN {}",rows_sql(scope).unwrap());
            let mut stmt=db.db.prepare(&query).unwrap();
            let details:Vec<String>=stmt.query_map([42i64],|row|row.get(3)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert!(details.iter().any(|detail|detail.contains("SEARCH")&&detail.contains(index)),"{details:?}");
        }
        let mut stmt=db.db.prepare("EXPLAIN QUERY PLAN DELETE FROM client_entries INDEXED BY client_range_leaf WHERE scope=1 AND cloudsync_leaf(path)=?1").unwrap();
        let details:Vec<String>=stmt.query_map([42i64],|row|row.get(3)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert!(details.iter().any(|detail|detail.contains("SEARCH")&&detail.contains("client_range_leaf")),"{details:?}");
    }
    #[test]
    fn persists_only_dirty_leaves_and_matches_the_peer(){
        let t=tempfile::tempdir().unwrap();
        let mut server=Index::open(&t.path().join("server.db"),t.path()).unwrap();
        let client=Index::open(&t.path().join("client.db"),t.path()).unwrap();
        let entries:Entries=(0..2048).map(|n|(format!("f-{n:05}"),Entry::directory())).collect();
        server.observe_scan(entries).unwrap();
        let before=server.snapshot().unwrap();
        let original=summarize(&server.db,SERVER).unwrap();
        client.save_remote(&Entries::new(),&before.entries,&before.epoch,before.seq).unwrap();
        assert_eq!(summarize(&client.db,REMOTE).unwrap(),original);
        let mut next=before.entries.clone();
        next.remove("f-00000");next.insert("new".into(),Entry::directory());
        server.observe_scan(next).unwrap();
        let transaction=server.db.unchecked_transaction().unwrap();
        let touched=refresh(&transaction,SERVER).unwrap();
        assert_eq!(touched,[leaf("f-00000"),leaf("new")].into_iter().collect::<BTreeSet<_>>().len());
        let expected=groups(&transaction,SERVER).unwrap();
        transaction.commit().unwrap();
        assert_ne!(expected,original);
        let after=server.snapshot().unwrap();
        client.save_remote(&before.entries,&after.entries,&after.epoch,after.seq).unwrap();
        assert_eq!(summarize(&client.db,REMOTE).unwrap(),expected);
        drop(server);
        let reopened=Index::open(&t.path().join("server.db"),t.path()).unwrap();
        assert_eq!(summarize(&reopened.db,SERVER).unwrap(),expected);
        assert_eq!(reopened.db.query_row("SELECT COUNT(*) FROM range_dirty WHERE scope=0",[],|r|r.get::<_,u64>(0)).unwrap(),0);
    }
    #[test]
    fn removing_last_server_leaf_preserves_remote_scope_and_clears_empty_branch(){
        let temp=tempfile::tempdir().unwrap();
        let path=temp.path().join("index.sqlite");
        let root=temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let mut db=Index::open(&path,&root).unwrap();
        let entry=Entry::directory();
        db.observe_scan(Entries::from([("single".into(),entry.clone())])).unwrap();
        let remote=db.snapshot().unwrap();
        db.save_remote(&Entries::new(),&remote.entries,&remote.epoch,remote.seq).unwrap();
        let server_before=summarize(&db.db,SERVER).unwrap();
        let remote_before=summarize(&db.db,REMOTE).unwrap();
        assert_eq!(server_before,remote_before);
        assert_eq!(server_before.len(),1);
        db.observe_scan(Entries::new()).unwrap();
        let tx=db.db.unchecked_transaction().unwrap();
        assert_eq!(refresh(&tx,SERVER).unwrap(),1);
        assert!(groups(&tx,SERVER).unwrap().is_empty());
        assert!(leaves(&tx,SERVER,&[branch(leaf("single"))]).unwrap().is_empty());
        assert_eq!(groups(&tx,REMOTE).unwrap(),remote_before);
        assert_eq!(refresh(&tx,REMOTE).unwrap(),0);
        tx.commit().unwrap();
        drop(db);
        let db=Index::open(&path,&root).unwrap();
        assert!(summarize(&db.db,SERVER).unwrap().is_empty());
        assert_eq!(summarize(&db.db,REMOTE).unwrap(),remote_before);
    }
    #[test]
    fn dense_refresh_matches_individual_leaf_queries(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");std::fs::create_dir(&root).unwrap();
        let index=Index::open(&temp.path().join("index.sqlite"),&root).unwrap();
        let t=index.db.unchecked_transaction().unwrap();
        for number in 0..20_000u64{
            let path=format!("file-{number:06}");
            let entry=Entry{kind:"file".into(),hash:cloudsync_base::model::digest(&number.to_le_bytes()),size:8,revision:number+1,..Default::default()};
            t.execute("INSERT INTO entries(path,entry,bucket) VALUES(?1,?2,?3)",params![path,serde_json::to_string(&entry).unwrap(),cloudsync_base::model::prefix(&path)]).unwrap();
        }
        let keys:Vec<u16>=t.prepare("SELECT leaf FROM range_dirty WHERE scope=0 ORDER BY leaf").unwrap().query_map([],|row|row.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert!(keys.len()>4096);
        refresh(&t,SERVER).unwrap();
        let dense=groups(&t,SERVER).unwrap();
        t.execute_batch("DELETE FROM range_leaves;DELETE FROM range_branches").unwrap();
        for batch in keys.chunks(1000){
            for key in batch{t.execute("INSERT INTO range_dirty VALUES(0,?1)",[key]).unwrap();}
            refresh(&t,SERVER).unwrap();
        }
        assert_eq!(groups(&t,SERVER).unwrap(),dense);
        t.commit().unwrap();
    }

}
