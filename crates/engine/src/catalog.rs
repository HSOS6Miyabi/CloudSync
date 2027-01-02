//! Derived content lookup catalog, not the authoritative live-tree index.
//! Path references select candidate local chunk sources; file bytes/hash must
//! still be verified when reused. Manifests can outlive their path references
//! until pruning, and removing an unreferenced manifest removes its chunk rows
//! through the foreign key rather than any user file.
use crate::index::Index;
use cloudsync_base::model::*;
use anyhow::{ensure,Result};
use rusqlite::{params,Connection,OptionalExtension};
use std::{fs::File,time::{SystemTime,UNIX_EPOCH}};
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()}
pub fn init(db:&Connection)->Result<()>{
    db.execute_batch("PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS content_manifests(hash TEXT PRIMARY KEY,manifest TEXT NOT NULL,created INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS content_manifests_created ON content_manifests(created);
        CREATE TABLE IF NOT EXISTS content_chunks(hash TEXT NOT NULL,file_hash TEXT NOT NULL REFERENCES content_manifests(hash) ON DELETE CASCADE,offset INTEGER NOT NULL,len INTEGER NOT NULL,PRIMARY KEY(hash,file_hash,offset)) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS content_chunk_file ON content_chunks(file_hash);
        CREATE TABLE IF NOT EXISTS content_paths(path TEXT PRIMARY KEY,file_hash TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS content_path_hash ON content_paths(file_hash);")?;
    let version:Option<String>=db.query_row("SELECT value FROM meta WHERE key='content_catalog'",[],|r|r.get(0)).optional()?;
    if version.as_deref()!=Some("1"){
        let t=db.unchecked_transaction()?;
        t.execute("DELETE FROM content_paths",[])?;
        let is_client:bool=t.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='endpoint') OR EXISTS(SELECT 1 FROM client_entries WHERE scope=2)",[],|r|r.get(0))?;
        let sql=if is_client{"SELECT path,entry FROM client_entries WHERE scope=2"}else{"SELECT path,entry FROM entries"};
        {let mut q=t.prepare(sql)?;let mut rows=q.query([])?;
        while let Some(r)=rows.next()?{let p:String=r.get(0)?;let e:Entry=serde_json::from_str(&r.get::<_,String>(1)?)?;set_path(&t,&p,&e)?;}}
        t.execute("INSERT INTO meta VALUES('content_catalog','1') ON CONFLICT(key) DO UPDATE SET value=excluded.value",[])?;
        t.commit()?;
    }
    Ok(())
}
pub fn set_path(db:&Connection,p:&str,e:&Entry)->Result<()>{
    if e.kind=="file"{
        db.prepare_cached("INSERT INTO content_paths VALUES (?1,?2) ON CONFLICT(path) DO UPDATE SET file_hash=excluded.file_hash")?.execute(params![p,e.hash])?;
    }else{db.prepare_cached("DELETE FROM content_paths WHERE path=?1")?.execute([p])?;}
    Ok(())
}
pub fn store(db:&Connection,manifests:&[Manifest])->Result<()>{
    if manifests.is_empty(){return Ok(());}
    let t=db.unchecked_transaction()?;
    store_in(&t,manifests)?;t.commit()?;Ok(())
}
pub fn store_in(t:&Connection,manifests:&[Manifest])->Result<()>{
    {
        let mut mf=t.prepare_cached("INSERT OR IGNORE INTO content_manifests VALUES (?1,?2,?3)")?;
        let mut ch=t.prepare_cached("INSERT OR IGNORE INTO content_chunks VALUES (?1,?2,?3,?4)")?;
        let mut exists=t.prepare_cached("SELECT EXISTS(SELECT 1 FROM content_manifests WHERE hash=?1)")?;
        for m in manifests{
            ensure!(m.valid()&&m.size<=i64::MAX as u64,"invalid content manifest");
            // Existing content hashes need no repeated serialization or chunk rows.
            if exists.query_row([&m.hash],|r|r.get::<_,bool>(0))?{continue;}
            mf.execute(params![m.hash,serde_json::to_string(m)?,now() as i64])?;
            for c in &m.chunks{ch.execute(params![c.hash,m.hash,c.offset as i64,c.len])?;}
        }
    }
    Ok(())
}
pub fn manifest_for(db:&Connection,hash:&str)->Result<Option<Manifest>>{
    let v:Option<String>=db.query_row("SELECT manifest FROM content_manifests WHERE hash=?1",[hash],|r|r.get(0)).optional()?;
    if let Some(v)=v{let m:Manifest=serde_json::from_str(&v)?;ensure!(m.valid()&&m.hash==hash,"invalid stored manifest");return Ok(Some(m));}
    Ok(None)
}
pub fn candidates(db:&Connection,c:&Chunk)->Result<Vec<(String,Chunk)>>{
    let mut q=db.prepare_cached("SELECT p.path,c.offset FROM content_chunks c JOIN content_paths p ON p.file_hash=c.file_hash WHERE c.hash=?1 AND c.len=?2 LIMIT 16")?;
    let rows=q.query_map(params![c.hash,c.len],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?)))?;
    let mut out=Vec::new();
    for r in rows{let(p,off)=r?;if off>=0{out.push((p,Chunk{offset:off as u64,len:c.len,hash:c.hash.clone()}));}}
    Ok(out)
}
pub fn reuse(w:&Workspace,c:&Chunk,sources:Vec<(String,Chunk)>)->Option<Vec<u8>>{
    reuse_verified(w,c,sources).map(VerifiedChunk::into_bytes)
}
pub fn reuse_verified(w:&Workspace,c:&Chunk,sources:Vec<(String,Chunk)>)->Option<VerifiedChunk>{
    for (p,source) in sources{
        let Ok(path)=w.path(&p)else{continue};
        // Do not turn a cache lookup into a Cloud Filter network download.
        if crate::cloud::is_placeholder(&path)&&!crate::cloud::is_resident_placeholder(&path){continue;}
        if source.hash!=c.hash||source.len!=c.len{continue}
        if let Ok(mut f)=File::open(path){if let Ok(b)=read_verified_chunk(&mut f,&source){return Some(b);}}
    }
    None
}
pub fn prune(db:&Connection)->Result<()>{
    let cutoff=now().saturating_sub(7*86400) as i64;
    db.execute("DELETE FROM content_manifests WHERE created<?1 AND NOT EXISTS(SELECT 1 FROM content_paths WHERE file_hash=content_manifests.hash)",[cutoff])?;
    Ok(())
}
#[derive(Default)]
pub struct Batch{manifests:Vec<Manifest>,chunks:usize}
impl Batch{
    pub fn add(&mut self,m:Manifest,flush:&mut impl FnMut(&[Manifest])->Result<()>)->Result<()>{
        self.chunks+=m.chunks.len();self.manifests.push(m);
        if self.manifests.len()>=128||self.chunks>=32768{self.flush(flush)?;}
        Ok(())
    }
    pub fn flush(&mut self,flush:&mut impl FnMut(&[Manifest])->Result<()>)->Result<()>{
        if !self.manifests.is_empty(){flush(&self.manifests)?;self.manifests.clear();self.chunks=0;}Ok(())
    }
}
pub fn observe(w:&Workspace,old:&Entries,mode:cloudsync_base::observer::Scan,mut flush:impl FnMut(&[Manifest])->Result<()>)->Result<Entries>{
    let mut batch=Batch::default();
    let next=cloudsync_base::observer::scan_content(w,old,mode,true,&mut |m|batch.add(m,&mut flush))?;
    batch.flush(&mut flush)?;
    Ok(next)
}
pub fn observe_local(w:&Workspace,db:&Index,old:&Entries,mode:cloudsync_base::observer::Scan)->Result<Entries>{
    observe(w,old,mode,|m|store(&db.db,m))
}

#[cfg(test)]
#[test]
fn catalog_prepared_exists_preserves_batch_rows_and_invalid_rollback()->Result<()>{
    let db=Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO meta VALUES('content_catalog','1');")?;
    init(&db)?;
    let first=manifest(&b"synthetic catalog one"[..])?;
    let second=manifest(&b"synthetic catalog two"[..])?;
    let absent=manifest(&b"synthetic catalog rollback candidate"[..])?;
    let mut invalid=first.clone();invalid.size+=1;
    assert!(first.valid()&&second.valid()&&absent.valid()&&!invalid.valid());
    fn rows(db:&Connection)->Result<(Vec<(String,String,i64)>,Vec<(String,String,i64,i64)>)>{
        let mut m=db.prepare("SELECT hash,manifest,created FROM content_manifests ORDER BY hash")?;
        let mr=m.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut c=db.prepare("SELECT hash,file_hash,offset,len FROM content_chunks ORDER BY hash,file_hash,offset")?;
        let cr=c.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((mr,cr))
    }
    store(&db,&[first.clone(),second.clone(),first.clone()])?;
    let before=rows(&db)?;
    let mut expected_manifest=vec![(first.hash.clone(),serde_json::to_string(&first)?),(second.hash.clone(),serde_json::to_string(&second)?)];expected_manifest.sort();
    assert_eq!(before.0.iter().map(|(id,raw,_)|(id.clone(),raw.clone())).collect::<Vec<_>>(),expected_manifest);
    let mut expected_chunks=Vec::new();
    for m in [&first,&second]{for c in &m.chunks{expected_chunks.push((c.hash.clone(),m.hash.clone(),c.offset as i64,c.len as i64));}}
    expected_chunks.sort();assert_eq!(before.1,expected_chunks);
    store(&db,&[second.clone(),first.clone(),second.clone()])?;
    assert_eq!(rows(&db)?,before,"existing manifests must not be rewritten");
    // Even a duplicate hash is validated before existence may skip it. The
    // caller's transaction must roll back an earlier new record on failure.
    assert!(store(&db,&[absent.clone(),invalid]).is_err());
    assert_eq!(rows(&db)?,before);assert!(manifest_for(&db,&absent.hash)?.is_none());
    assert_eq!(manifest_for(&db,&first.hash)?.unwrap(),first);
    assert_eq!(manifest_for(&db,&second.hash)?.unwrap(),second);
    Ok(())
}
