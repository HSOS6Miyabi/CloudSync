//! Owned test-only model: build unpublished private shard SQLite artifacts in
//! bounded parallel workers. No Direct, Store, real index, or publication API.
//! This is not a product transaction design, performance claim, or authority
//! for sharing a live index across workers.
use super::{copy_direct_shard_rows,small_direct_shard_layout};
use crate::{model,remote_store::Stat};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OpenFlags};
use std::{fs,path::Path};

const OWNER:&str=r#"{"schema":1,"owner":"owned-shard-build-model"}"#;
const SHARDS:[i64;8]=[0,1,2,3,4,5,6,7];
const WORKERS:usize=2;
const MAX_ROWS:i64=64;
const MAX_BYTES:i64=64*1024;

type Rows=Vec<(String,String,String)>;
#[derive(Debug,PartialEq,Eq)]
struct Semantic{
    page:i64,
    schema:Vec<(String,String)>,
    metadata:Vec<(String,String)>,
    rows:Rows,
}

fn ordinary_source(path:&Path)->Result<Connection>{
    let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let (count,bytes):(i64,i64)=db.query_row(
        "SELECT COUNT(*),COALESCE(SUM(length(CAST(path AS BLOB))+length(CAST(entry AS BLOB))+length(CAST(stamp AS BLOB))),0) FROM direct_files",[],
        |r|Ok((r.get(0)?,r.get(1)?)))?;
    ensure!((0..=MAX_ROWS).contains(&count)&&(0..=MAX_BYTES).contains(&bytes),"synthetic shard model bound");
    Ok(db)
}
fn original_rows(db:&Connection,shard:i64)->Result<Rows>{
    let mut q=db.prepare("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path")?;
    let rows=q.query_map([shard],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn dirty(db:&Connection)->Result<Vec<i64>>{
    let mut q=db.prepare("SELECT shard FROM direct_dirty ORDER BY shard")?;
    let rows=q.query_map([],|r|r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn fixture_name(shard:i64,row:usize)->Result<String>{
    (0..4096).map(|nonce|format!("owned-{shard}-{row}-{nonce:04}.bin"))
        .find(|name|i64::from(model::prefix(name))==shard).context("synthetic path prefix unavailable")
}
fn create_source(path:&Path)->Result<()>{
    let mut db=Connection::open(path)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
    let tx=db.transaction()?;
    tx.execute_batch("CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID; CREATE INDEX direct_shard ON direct_files(shard,path);CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);")?;
    // Empty, small, dense and individually oversized source shard shapes.
    for (shard,count) in SHARDS.into_iter().zip([0usize,1,2,5,8,1,3,6]){
        tx.execute("INSERT INTO direct_dirty VALUES(?1)",[shard])?;
        for i in 0..count{
            let name=fixture_name(shard,i)?;
            let payload=format!("owned-model-{shard}-{i}");
            let e=model::manifest(payload.as_bytes())?.entry().wire();
            let stamp=Stat{file:true,size:e.size,modified:Some(if shard==5{"x".repeat(1200)}else{"owned-fixture-modified".into()})};
            tx.execute("INSERT INTO direct_files VALUES(?1,?2,?3,?4)",params![name,shard,serde_json::to_string(&e)?,serde_json::to_string(&stamp)?])?;
        }
    }
    tx.commit()?;drop(db);
    Ok(())
}
fn readback(path:&Path,expected:&Rows,expected_page:i64)->Result<Semantic>{
    let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let page=db.query_row("PRAGMA page_size",[],|r|r.get::<_,i64>(0))?;
    ensure!(page==expected_page,"synthetic shard page layout differs");
    ensure!(db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?=="ok","synthetic shard integrity failed");
    let schema={
        let mut q=db.prepare("SELECT name,sql FROM sqlite_schema WHERE type='table' ORDER BY name")?;
        let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<(String,String)>>>()?
    };
    ensure!(schema==vec![
        ("files".to_owned(),"CREATE TABLE files(path TEXT PRIMARY KEY,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID".to_owned()),
        ("metadata".to_owned(),"CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL)".to_owned()),
    ],"synthetic shard schema differs");
    let metadata={
        let mut q=db.prepare("SELECT key,value FROM metadata ORDER BY key")?;
        let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?;
        rows.collect::<rusqlite::Result<Vec<(String,String)>>>()?
    };
    ensure!(metadata==vec![("owner".to_owned(),OWNER.to_owned())],"synthetic shard owner differs");
    let rows={
        let mut q=db.prepare("SELECT path,entry,stamp FROM files ORDER BY path")?;
        let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        rows.collect::<rusqlite::Result<Rows>>()?
    };
    ensure!(&rows==expected,"synthetic shard rows differ");
    Ok(Semantic{page,schema,metadata,rows})
}
fn build_one(source:&Path,work:&Path,shard:i64,fail:Option<i64>)->Result<(i64,Semantic)>{
    // This model reads an independently created closed source fixture. It
    // cannot establish a safe shared snapshot of a changing production DB.
    let src=ordinary_source(source)?;
    let expected=original_rows(&src,shard)?;
    let compact=small_direct_shard_layout(&src,shard);
    let tmp=tempfile::NamedTempFile::new_in(work)?;
    let page;
    {
        let mut db=Connection::open(tmp.path())?;
        if compact{
            db.execute_batch("PRAGMA page_size=2048;")?;
            ensure!(db.query_row("PRAGMA page_size",[],|r|r.get::<_,i64>(0))?==2048,"small shard page size was not applied");
        }
        db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;")?;
        ensure!(db.query_row("PRAGMA synchronous",[],|r|r.get::<_,i64>(0))?==2,"synthetic shard FULL not active");
        ensure!(db.query_row("PRAGMA journal_mode",[],|r|r.get::<_,String>(0))?.eq_ignore_ascii_case("delete"),"synthetic journal mode differs");
        page=db.query_row("PRAGMA page_size",[],|r|r.get::<_,i64>(0))?;
        let t=db.transaction()?;
        t.execute_batch("CREATE TABLE files(path TEXT PRIMARY KEY,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        t.execute("INSERT INTO metadata VALUES('owner',?1)",[OWNER])?;
        copy_direct_shard_rows(&src,&t,shard)?;
        if fail==Some(shard){anyhow::bail!("owned synthetic shard build interrupted before commit");}
        t.commit()?;
    }
    let sem=readback(tmp.path(),&expected,page)?;
    // Only own never-published temporary artifacts are dropped. No pathname
    // disposal of a published object, no remote operation or dirty update.
    drop(tmp);
    Ok((shard,sem))
}
fn parallel(source:&Path,work:&Path,fail:Option<i64>)->Result<Vec<(i64,Semantic)>>{
    let mut results=std::thread::scope(|scope|->Result<Vec<(i64,Semantic)>>{
        let mut handles=vec![];
        for worker in 0..WORKERS{
            handles.push(scope.spawn(move||->Result<Vec<(i64,Semantic)>>{
                let mut rows=vec![];
                for shard in SHARDS.into_iter().skip(worker).step_by(WORKERS){
                    rows.push(build_one(source,work,shard,fail)?);
                }
                Ok(rows)
            }));
        }
        // Join every owned worker even when one failed; no new work or
        // publication after this failure by the parent and no forced stop.
        let mut rows=vec![];let mut error=None;
        for handle in handles{
            match handle.join(){
                Ok(Ok(mut built))=>rows.append(&mut built),
                Ok(Err(e))=>if error.is_none(){error=Some(e);},
                Err(_)=>if error.is_none(){error=Some(anyhow::anyhow!("owned shard worker panicked"));},
            }
        }
        if let Some(e)=error{return Err(e);}
        Ok(rows)
    })?;
    results.sort_by_key(|(key,_)|*key);
    Ok(results)
}
#[test]
fn bounded_parallel_private_shard_model_matches_serial_retains_dirty_on_failure()->Result<()>{
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let source=t.path().join("synthetic-source.sqlite");
    let serial=t.path().join("serial");let concurrent=t.path().join("parallel");let failure=t.path().join("failed");
    let published=t.path().join("dummy-published");
    for folder in [&serial,&concurrent,&failure,&published]{fs::create_dir(folder)?;}
    create_source(&source)?;
    let before=fs::read(&source)?;
    let src=ordinary_source(&source)?;
    ensure!(dirty(&src)?.as_slice()==SHARDS.as_slice(),"synthetic dirty set differs");
    ensure!(small_direct_shard_layout(&src,0)&&small_direct_shard_layout(&src,1)&&!small_direct_shard_layout(&src,3)&&!small_direct_shard_layout(&src,5),"synthetic layout coverage differs");
    drop(src);
    // Dummy published bytes represent a prior acknowledged version. Neither
    // build model receives this path, or is permitted to modify its contents.
    let mut originals=vec![];
    for shard in SHARDS{
        let path=published.join(format!("{shard:02x}.sqlite"));
        let payload=format!("prior synthetic published shard {shard}");
        fs::write(&path,payload.as_bytes())?;
        originals.push((path,payload.into_bytes()));
    }
    let serial_results:Vec<_>=SHARDS.into_iter().map(|s|build_one(&source,&serial,s,None)).collect::<Result<_>>()?;
    let parallel_results=parallel(&source,&concurrent,None)?;
    ensure!(serial_results==parallel_results&&parallel_results.len()==SHARDS.len(),"parallel semantic equivalence differs");
    let err=parallel(&source,&failure,Some(3)).err().context("synthetic failure accepted")?;
    ensure!(err.to_string()=="owned synthetic shard build interrupted before commit","wrong synthetic failure");
    let db=ordinary_source(&source)?;
    ensure!(dirty(&db)?.as_slice()==SHARDS.as_slice(),"build model cleared dirty state");
    drop(db);
    ensure!(fs::read(&source)?==before,"build model changed source bytes");
    for (path,payload) in originals{ensure!(fs::read(path)?==payload,"build model changed prior published bytes");}
    ensure!(fs::read_dir(&published)?.count()==SHARDS.len(),"build model changed published membership");
    for folder in [&serial,&concurrent,&failure]{ensure!(fs::read_dir(folder)?.next().is_none(),"owned temporary artifact remained");}
    println!("DIRECT_SHARD_BUILD_MODEL_PASS shards=8 workers=2 semantic_match=8 failure_retained_dirty=8 prior_published_retained=8");
    t.disable_cleanup(false);Ok(())
}