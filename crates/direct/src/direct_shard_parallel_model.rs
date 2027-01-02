//! Owned test-only model: build unpublished private shard SQLite artifacts in
//! bounded parallel workers. No Direct, Store, real index, or publication API.
//! This is not a product transaction design, performance claim, or authority
//! for sharing a live index across workers.
use super::{copy_direct_shard_rows,small_direct_shard_layout};
use cloudsync_base::model;
use crate::remote_store::Stat;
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
    bounded_source(path,MAX_ROWS,MAX_BYTES)
}
fn bounded_source(path:&Path,max_rows:i64,max_bytes:i64)->Result<Connection>{
    let db=Connection::open_with_flags(path,OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
    let (count,bytes):(i64,i64)=db.query_row(
        "SELECT COUNT(*),COALESCE(SUM(length(CAST(path AS BLOB))+length(CAST(entry AS BLOB))+length(CAST(stamp AS BLOB))),0) FROM direct_files",[],
        |r|Ok((r.get(0)?,r.get(1)?)))?;
    ensure!((0..=max_rows).contains(&count)&&(0..=max_bytes).contains(&bytes),"synthetic shard model bound");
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
    let src=ordinary_source(source)?;
    let (key,sem,_)=build_from_source(&src,work,shard,fail)?;
    Ok((key,sem))
}
#[derive(Default)]
struct BuildTiming{lookup_us:u128,build_us:u128,readback_us:u128}
fn build_from_source(src:&Connection,work:&Path,shard:i64,fail:Option<i64>)->Result<(i64,Semantic,BuildTiming)>{
    // This model reads an independently created closed source fixture. It
    // cannot establish a safe shared snapshot of a changing production DB.
    let start=std::time::Instant::now();
    let expected=original_rows(src,shard)?;
    let compact=small_direct_shard_layout(src,shard);
    let lookup_us=start.elapsed().as_micros();
    let start=std::time::Instant::now();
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
        copy_direct_shard_rows(src,&t,shard)?;
        if fail==Some(shard){anyhow::bail!("owned synthetic shard build interrupted before commit");}
        t.commit()?;
    }
    let build_us=start.elapsed().as_micros();
    let start=std::time::Instant::now();
    let sem=readback(tmp.path(),&expected,page)?;
    // Only own never-published temporary artifacts are dropped. No pathname
    // disposal of a published object, no remote operation or dirty update.
    drop(tmp);
    Ok((shard,sem,BuildTiming{lookup_us,build_us,readback_us:start.elapsed().as_micros()}))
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
const LARGE_ROWS:i64=160;
const LARGE_BYTES:i64=1024*1024;
const LARGE_SHARDS:usize=119;
type Measured=(i64,Semantic,BuildTiming);

fn source_no_sidecars(path:&Path)->Result<()>{
    let base=path.file_name().and_then(|s|s.to_str()).context("synthetic source filename")?;
    for suffix in ["-journal","-wal","-shm"]{
        let side=path.with_file_name(format!("{base}{suffix}"));
        ensure!(fs::symlink_metadata(side).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"synthetic source sidecar was not absent");
    }
    Ok(())
}
fn create_large_source(path:&Path)->Result<Vec<i64>>{
    let mut db=Connection::open(path)?;
    db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
    let tx=db.transaction()?;
    tx.execute_batch("CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID; CREATE INDEX direct_shard ON direct_files(shard,path);CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);")?;
    let mut concat=blake3::Hasher::new();let mut keys=std::collections::BTreeSet::new();
    for i in 0..LARGE_ROWS{
        let name=format!("item-{i:05}.bin");
        let payload=blake3::hash(format!("direct-benchmark-v1:{i:05}").as_bytes());
        concat.update(payload.as_bytes());
        let e=model::manifest(&payload.as_bytes()[..])?.entry().wire();
        let stamp=Stat{file:true,size:e.size,modified:Some("owned-fixture-modified".into())};
        let shard=i64::from(model::prefix(&name));keys.insert(shard);
        tx.execute("INSERT INTO direct_files VALUES(?1,?2,?3,?4)",params![name,shard,serde_json::to_string(&e)?,serde_json::to_string(&stamp)?])?;
        tx.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)",[shard])?;
    }
    ensure!(concat.finalize().to_hex().as_str()=="63e49479ef5201a8398a1404af40a72652ef7d98ef8fd5f03e124eb811bfd876","synthetic workload bytes differ");
    ensure!(keys.len()==LARGE_SHARDS,"synthetic workload shard count differs");
    tx.commit()?;drop(db);source_no_sidecars(path)?;
    Ok(keys.into_iter().collect())
}
fn large_open(source:&Path,keys:&[i64])->Result<Connection>{
    source_no_sidecars(source)?;
    let db=bounded_source(source,LARGE_ROWS,LARGE_BYTES)?;
    ensure!(db.query_row("SELECT COUNT(*) FROM direct_files",[],|r|r.get::<_,i64>(0))?==LARGE_ROWS&&dirty(&db)?.as_slice()==keys,"large synthetic source differs");
    Ok(db)
}
fn large_serial(source:&Path,work:&Path,keys:&[i64])->Result<Vec<Measured>>{
    let src=large_open(source,keys)?;
    keys.iter().map(|&shard|build_from_source(&src,work,shard,None)).collect()
}
fn large_parallel(source:&Path,work:&Path,keys:&[i64],fail:Option<i64>)->Result<Vec<Measured>>{
    ensure!(keys.len()==LARGE_SHARDS,"large synthetic shard count bound");
    let mut results=std::thread::scope(|scope|->Result<Vec<Measured>>{
        let mut handles=vec![];
        for worker in 0..WORKERS{
            handles.push(scope.spawn(move||->Result<Vec<Measured>>{
                // A closed synthetic source has one independent read-only
                // SQLite connection per worker, not one full scan per shard.
                let src=large_open(source,keys)?;
                keys.iter().skip(worker).step_by(WORKERS)
                    .map(|&shard|build_from_source(&src,work,shard,fail)).collect()
            }));
        }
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
    results.sort_by_key(|(key,_,_)|*key);Ok(results)
}
fn timings(rows:&[Measured])->BuildTiming{
    let mut total=BuildTiming::default();
    for (_,_,t) in rows{
        total.lookup_us+=t.lookup_us;total.build_us+=t.build_us;total.readback_us+=t.readback_us;
    }
    total
}
#[test]
fn bounded_parallel_private_shard_model_119_synthetic_workload()->Result<()>{
    // Deterministic names and payload like the prior equal-byte benchmark,
    // but fewer rows: every shard costs several forced writes; synthetic Stat/owner, not that product DB's raw rows.
    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let source=t.path().join("synthetic-160.sqlite");
    let serial=t.path().join("serial");let concurrent=t.path().join("parallel");let failure=t.path().join("failed");
    let published=t.path().join("dummy-published");
    for folder in [&serial,&concurrent,&failure,&published]{fs::create_dir(folder)?;}
    let keys=create_large_source(&source)?;
    let before=fs::read(&source)?;
    let mut previous=vec![];
    for &shard in &keys{
        let path=published.join(format!("{shard:02x}.sqlite"));
        let bytes=format!("prior synthetic published shard {shard}").into_bytes();
        fs::write(&path,&bytes)?;previous.push((path,bytes));
    }
    let start=std::time::Instant::now();let serial_results=large_serial(&source,&serial,&keys)?;
    let serial_wall=start.elapsed().as_micros();
    let start=std::time::Instant::now();let parallel_results=large_parallel(&source,&concurrent,&keys,None)?;
    let parallel_wall=start.elapsed().as_micros();
    ensure!(serial_results.len()==LARGE_SHARDS&&parallel_results.len()==LARGE_SHARDS,"large synthetic shard cardinality differs");
    ensure!(serial_results.iter().zip(&parallel_results).all(|((a,x,_),(b,y,_))|a==b&&x==y),"large parallel semantic equivalence differs");
    ensure!(serial_results.iter().map(|(_,s,_)|s.rows.len()).sum::<usize>()==LARGE_ROWS as usize,"large synthetic row count differs");
    let err=large_parallel(&source,&failure,&keys,Some(keys[3])).err().context("large synthetic failure accepted")?;
    ensure!(err.to_string()=="owned synthetic shard build interrupted before commit","wrong large synthetic failure");
    let db=large_open(&source,&keys)?;ensure!(dirty(&db)?==keys,"large build model cleared dirty state");drop(db);
    source_no_sidecars(&source)?;ensure!(fs::read(&source)?==before,"large model changed source bytes");
    ensure!(fs::read_dir(&published)?.count()==LARGE_SHARDS,"large model changed published membership");
    for (path,bytes) in previous{ensure!(fs::read(path)?==bytes,"large model changed prior published bytes");}
    for folder in [&serial,&concurrent,&failure]{ensure!(fs::read_dir(folder)?.next().is_none(),"large model owned artifact remained");}
    let a=timings(&serial_results);let b=timings(&parallel_results);
    println!("DIRECT_SHARD_BUILD_119_MODEL_PASS rows=160 shards=119 workers=2 semantic_match=119 failure_retained_dirty=119 prior_published_retained=119");
    // Fixed synthetic only. Serial then parallel, not a controlled speed
    // comparison. Cumulative worker timings do not add to parallel wall time.
    println!("DIRECT_SHARD_BUILD_119_MODEL_TIMING serial_wall_us={serial_wall} parallel_wall_us={parallel_wall} serial_lookup_us={} serial_build_us={} serial_readback_us={} parallel_lookup_us={} parallel_build_us={} parallel_readback_us={}",a.lookup_us,a.build_us,a.readback_us,b.lookup_us,b.build_us,b.readback_us);
    t.disable_cleanup(false);Ok(())
}
// A separate model for the ordering boundary, not a new Direct implementation.
// All state is owned synthetic SQLite. Workers see only the closed, immutable
// source and private staging directory; they never receive either ledger.
// A dummy publication receipt cannot establish actual Store replay safety,
// cross-connection snapshot equivalence in the product, or crash durability.
const EARLY:i64=1;const LATER:i64=2;const OUTSIDE_WINDOW:i64=3;
const ORDERED_KEYS:[i64;3]=[EARLY,LATER,OUTSIDE_WINDOW];
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum OrderedFault{None,BeforePublish,AfterPublishBeforeAck}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum OrderedEvent{Built(i64),Attempt(i64),Published(i64),Acked(i64),Fault(i64,OrderedFault)}

fn ordered_db(path:&Path)->Result<Connection>{
    let db=Connection::open(path)?;
    db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;")?;
    ensure!(db.query_row("PRAGMA synchronous",[],|r|r.get::<_,i64>(0))?==2,"dummy ledger FULL not active");
    ensure!(db.query_row("PRAGMA journal_mode",[],|r|r.get::<_,String>(0))?.eq_ignore_ascii_case("delete"),"dummy ledger journal differs");
    Ok(db)
}
fn create_ordered_ledgers(catalog:&Path,published:&Path)->Result<()>{
    let mut cat=ordered_db(catalog)?;
    let tx=cat.transaction()?;
    tx.execute_batch("CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);")?;
    for shard in ORDERED_KEYS{tx.execute("INSERT INTO direct_dirty VALUES(?1)",[shard])?;}
    tx.commit()?;drop(cat);
    let mut pubdb=ordered_db(published)?;
    let tx=pubdb.transaction()?;
    tx.execute_batch("CREATE TABLE dummy_receipt(shard INTEGER PRIMARY KEY,payload TEXT NOT NULL,receipt INTEGER NOT NULL);")?;
    for shard in ORDERED_KEYS{tx.execute("INSERT INTO dummy_receipt VALUES(?1,?2,0)",params![shard,format!("older synthetic {shard}")])?;}
    tx.commit()?;drop(pubdb);Ok(())
}
fn semantic_payload(sem:&Semantic)->Result<String>{
    Ok(serde_json::to_string(&(sem.page,&sem.schema,&sem.metadata,&sem.rows))?)
}
type DummyReceipt=(i64,String,i64);
fn receipt_rows(db:&Connection)->Result<Vec<DummyReceipt>>{
    let mut q=db.prepare("SELECT shard,payload,receipt FROM dummy_receipt ORDER BY shard")?;
    let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn ordered_pair(source:&Path,work:&Path,pair:&[i64])->Result<Vec<(i64,Semantic)>>{
    ensure!((1..=WORKERS).contains(&pair.len()),"synthetic dispatch window exceeded");
    if pair.len()==1{return Ok(vec![build_one(source,work,pair[0],None)?]);}
    let (a,b)=(pair[0],pair[1]);
    // B's result is signalled only after FULL commit and semantic readback.
    // Use a bounded channel, explicit timeout and natural joins, never sleep
    // or kill. A can finish before B; publication cannot start before B does.
    std::thread::scope(|scope|->Result<Vec<(i64,Semantic)>>{
        let (tx,rx)=std::sync::mpsc::sync_channel(1);
        let first=scope.spawn(move||build_one(source,work,a,None));
        let later=scope.spawn(move||{
            let result=build_one(source,work,b,None);
            tx.send(result).map_err(|_|anyhow::anyhow!("synthetic completion receiver closed"))
        });
        let second=rx.recv_timeout(std::time::Duration::from_secs(30));
        // Capacity one and one send: sender never waits for receiver after
        // timeout. Both finite, owned build workers are joined naturally.
        let first=first.join().map_err(|_|anyhow::anyhow!("synthetic first worker panicked"));
        let later=later.join().map_err(|_|anyhow::anyhow!("synthetic later worker panicked"));
        later??;
        let second=second.context("synthetic later build completion timed out/disconnected")??;
        let first=first??;
        // Return in observed completion-gate order, deliberately not publish order.
        Ok(vec![second,first])
    })
}
fn ordered_publish_one(cat:&Connection,published:&Connection,shard:i64,sem:&Semantic,fault:OrderedFault,events:&mut Vec<OrderedEvent>)->Result<bool>{
    events.push(OrderedEvent::Attempt(shard));
    if fault==OrderedFault::BeforePublish{
        events.push(OrderedEvent::Fault(shard,fault));
        return Ok(false);
    }
    let payload=semantic_payload(sem)?;
    let (old,receipt):(String,i64)=published.query_row("SELECT payload,receipt FROM dummy_receipt WHERE shard=?1",[shard],|r|Ok((r.get(0)?,r.get(1)?)))?;
    // The second dummy receipt is only accepted for the identical semantic
    // artifact. This explicitly models equality, not a safe real remote retry.
    if receipt>0{ensure!(old==payload,"synthetic repeat payload differs");}
    ensure!(published.execute("UPDATE dummy_receipt SET payload=?1,receipt=receipt+1 WHERE shard=?2",params![payload,shard])?==1,"dummy publication row missing");
    events.push(OrderedEvent::Published(shard));
    if fault==OrderedFault::AfterPublishBeforeAck{
        events.push(OrderedEvent::Fault(shard,fault));
        return Ok(false);
    }
    ensure!(cat.execute("DELETE FROM direct_dirty WHERE shard=?1",[shard])?==1,"dummy acknowledge row missing");
    events.push(OrderedEvent::Acked(shard));Ok(true)
}
fn ordered_round(source:&Path,work:&Path,cat:&Connection,published:&Connection,parallel:bool,fault:OrderedFault,events:&mut Vec<OrderedEvent>)->Result<bool>{
    let pending=dirty(cat)?;
    ensure!(pending.iter().all(|s|ORDERED_KEYS.contains(s)),"unexpected dummy dirty shard");
    let window=if parallel{WORKERS}else{1};
    for pair in pending.chunks(window){
        let mut built=ordered_pair(source,work,pair)?;
        for (key,_) in &built{events.push(OrderedEvent::Built(*key));}
        built.sort_by_key(|(key,_)|*key);
        for (shard,sem) in built{
            let inject=if shard==ORDERED_KEYS[0]{fault}else{OrderedFault::None};
            if !ordered_publish_one(cat,published,shard,&sem,inject,events)?{return Ok(false);}
        }
    }
    Ok(true)
}
fn visible_order(events:&[OrderedEvent])->Vec<OrderedEvent>{
    events.iter().copied().filter(|e|!matches!(e,OrderedEvent::Built(_))).collect()
}
#[derive(Debug,PartialEq,Eq)]
struct OrderedOutcome{
    before_retry:Vec<DummyReceipt>,
    dirty_before_retry:Vec<i64>,
    final_receipts:Vec<DummyReceipt>,
    events:Vec<OrderedEvent>,
}
fn exercise_ordered_fault(source:&Path,work:&Path,parallel:bool,fault:OrderedFault)->Result<OrderedOutcome>{
    fs::create_dir(work)?;
    let catalog=work.join("catalog.sqlite");let ledger=work.join("dummy-published.sqlite");
    let private=work.join("private");fs::create_dir(&private)?;
    create_ordered_ledgers(&catalog,&ledger)?;
    let cat=ordered_db(&catalog)?;let published=ordered_db(&ledger)?;
    let before=receipt_rows(&published)?;
    let mut events=vec![];
    ensure!(!ordered_round(source,&private,&cat,&published,parallel,fault,&mut events)?,"injected fault did not stop model");
    let expected_prefix=match fault{
        OrderedFault::BeforePublish=>vec![OrderedEvent::Attempt(EARLY),OrderedEvent::Fault(EARLY,fault)],
        OrderedFault::AfterPublishBeforeAck=>vec![OrderedEvent::Attempt(EARLY),OrderedEvent::Published(EARLY),OrderedEvent::Fault(EARLY,fault)],
        OrderedFault::None=>anyhow::bail!("expected a fault"),
    };
    ensure!(visible_order(&events)==expected_prefix,"later publication or acknowledgement after fault");
    if parallel{
        let b=events.iter().position(|e|*e==OrderedEvent::Built(LATER)).context("later private build missing")?;
        let a=events.iter().position(|e|*e==OrderedEvent::Attempt(EARLY)).context("earlier publication attempt missing")?;
        ensure!(b<a,"later private build did not precede earlier publish attempt");
        ensure!(!events.contains(&OrderedEvent::Built(OUTSIDE_WINDOW)),"dispatch exceeded bounded window");
    }
    drop(cat);drop(published);
    // Natural close/reopen, not a power loss simulation. The publish ledger
    // is independent from the dirty database, so the unacknowledged success
    // can be recovered without mutating the closed source fixture.
    let cat=ordered_db(&catalog)?;let published=ordered_db(&ledger)?;
    let dirty_before_retry=dirty(&cat)?;
    let before_retry=receipt_rows(&published)?;
    ensure!(dirty_before_retry.as_slice()==ORDERED_KEYS.as_slice(),"dirty cleared before dummy acknowledgement");
    if fault==OrderedFault::BeforePublish{ensure!(before_retry==before,"failed publication altered dummy receipt");}
    else{
        let old_a=before.first().context("missing initial receipt")?;
        let actual_a=before_retry.first().context("missing published receipt")?;
        let (_,sem)=build_one(source,&private,EARLY,None)?;
        ensure!(old_a.2==0&&actual_a.2==1&&actual_a.1==semantic_payload(&sem)?,"unacknowledged publication not durable");
        ensure!(before_retry[1..]==before[1..],"later receipt changed before retry");
    }
    ensure!(ordered_round(source,&private,&cat,&published,parallel,OrderedFault::None,&mut events)?,"retry round failed");
    ensure!(dirty(&cat)?.is_empty(),"dummy acknowledgement did not clear all shards");
    let final_receipts=receipt_rows(&published)?;
    let mut expected=expected_prefix;
    for shard in ORDERED_KEYS{
        expected.extend([OrderedEvent::Attempt(shard),OrderedEvent::Published(shard),OrderedEvent::Acked(shard)]);
        let (_,sem)=build_one(source,&private,shard,None)?;
        let count=if shard==EARLY&&fault==OrderedFault::AfterPublishBeforeAck{2}else{1};
        ensure!(final_receipts.contains(&(shard,semantic_payload(&sem)?,count)),"final dummy semantic or receipt count differs");
    }
    let events=visible_order(&events);
    ensure!(events==expected,"ordered publication/acknowledgement trace differs");
    ensure!(fs::read_dir(&private)?.next().is_none(),"private temporary artifact leaked");
    Ok(OrderedOutcome{before_retry,dirty_before_retry,final_receipts,events})
}
#[test]
fn bounded_ordered_dummy_publish_fault_and_unacknowledged_reopen_match_serial()->Result<()>{
    let t=tempfile::tempdir()?;
    let source=t.path().join("closed-source.sqlite");create_source(&source)?;
    source_no_sidecars(&source)?;
    let source_before=fs::read(&source)?;
    for (name,fault) in [("publish-fail",OrderedFault::BeforePublish),("ack-interrupted",OrderedFault::AfterPublishBeforeAck)]{
        let serial=exercise_ordered_fault(&source,&t.path().join(format!("{name}-serial")),false,fault)?;
        let parallel=exercise_ordered_fault(&source,&t.path().join(format!("{name}-parallel")),true,fault)?;
        ensure!(serial==parallel,"parallel dummy result diverges from serial oracle");
        source_no_sidecars(&source)?;ensure!(fs::read(&source)?==source_before,"immutable synthetic source changed");
    }
    println!("DIRECT_ORDERED_DUMMY_MODEL_PASS fault_cases=2 serial_match=2 later_build_before_fault=2 natural_reopen=2 no_real_store=true");
    Ok(())
}
#[test]
fn generation_fenced_ack_retains_dirty_when_generation_advances()->Result<()>{
    let t=tempfile::tempdir()?;
    let catalog=t.path().join("gen-catalog.sqlite");
    let mut cat=ordered_db(&catalog)?;
    {
        let tx=cat.transaction()?;
        tx.execute_batch("CREATE TABLE direct_dirty_gen(shard INTEGER PRIMARY KEY, generation INTEGER NOT NULL);")?;
        tx.execute("INSERT INTO direct_dirty_gen VALUES(1, 10),(2, 20)",[])?;
        tx.commit()?;
    }
    let snap_1:i64=cat.query_row("SELECT generation FROM direct_dirty_gen WHERE shard=1",[],|r|r.get(0))?;
    let snap_2:i64=cat.query_row("SELECT generation FROM direct_dirty_gen WHERE shard=2",[],|r|r.get(0))?;
    cat.execute("UPDATE direct_dirty_gen SET generation=generation+1 WHERE shard=2",[])?;
    let cleared_1=cat.execute("DELETE FROM direct_dirty_gen WHERE shard=?1 AND generation=?2",params![1i64,snap_1])?;
    let cleared_2=cat.execute("DELETE FROM direct_dirty_gen WHERE shard=?1 AND generation=?2",params![2i64,snap_2])?;
    ensure!(cleared_1==1,"matching generation did not clear dirty shard");
    ensure!(cleared_2==0,"stale generation falsely cleared dirty shard");
    drop(cat);
    let cat=ordered_db(&catalog)?;
    let remaining:Vec<(i64,i64)>=cat.prepare("SELECT shard,generation FROM direct_dirty_gen ORDER BY shard")?
        .query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
    ensure!(remaining==vec![(2,21)],"remaining dirty generation mismatch after reopen");
    let cleared_2_fresh=cat.execute("DELETE FROM direct_dirty_gen WHERE shard=?1 AND generation=?2",params![2i64,21i64])?;
    ensure!(cleared_2_fresh==1,"fresh generation did not clear dirty shard");
    let final_count:i64=cat.query_row("SELECT COUNT(*) FROM direct_dirty_gen",[],|r|r.get(0))?;
    ensure!(final_count==0,"dirty table not empty after fresh generation ack");
    println!("DIRECT_GENERATION_FENCE_MODEL_PASS matched_cleared=1 stale_retained=1 reopen_recovered=1");
    Ok(())
}
