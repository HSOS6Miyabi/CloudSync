use cloudsync::{index::Index,model::*};
use std::{fs,time::Instant};

#[test]
fn streaming_scan_is_atomic_and_keeps_moved_identity(){
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&t.path().join("state")).unwrap();
    fs::write(root.join("a"),b"original").unwrap();
    let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
    db.observe_filesystem(&w,true).unwrap();
    let old=db.entry("a").unwrap();
    let seq=db.seq().unwrap();
    assert!(db.observe_stream(|_,visit|{visit("new".into(),Entry::directory(),None)?;anyhow::bail!("interrupted enumeration")}).is_err());
    assert_eq!(db.seq().unwrap(),seq);assert!(!db.entry("new").unwrap().exists());
    fs::rename(root.join("a"),root.join("b")).unwrap();
    db.observe_filesystem(&w,true).unwrap();
    assert!(!db.entry("a").unwrap().exists());
    assert_eq!(db.entry("b").unwrap().object_id,old.object_id);
    assert_eq!(db.ranges().unwrap().groups,summaries(&db.snapshot().unwrap().entries));
}

#[test]
#[ignore="million-record storage benchmark; run explicitly in release mode"]
fn million_record_streaming_index(){
    let count:usize=std::env::var("CLOUDSYNC_BENCH_RECORDS").ok().and_then(|n|n.parse().ok()).unwrap_or(1_000_000);
    let t=tempfile::tempdir().unwrap();
    let path=t.path().join("index.db");
    let mut db=Index::open(&path,t.path()).unwrap();
    let e=manifest(&b"small file"[..]).unwrap().entry();
    let begin=Instant::now();
    db.observe_stream(|_,visit|{
        for i in 0..count{
            let mut e=e.clone();e.file_key=format!("volume:{i}");
            visit(format!("file-{i:07}"),e,None)?;
        }
        Ok(())
    }).unwrap();
    println!("METRIC indexed_records={} ingest_ms={}",count,begin.elapsed().as_millis());
    let epoch=db.epoch().unwrap();let seq=db.seq().unwrap();
    let begin=Instant::now();let mut after=String::new();let mut seen=0;
    loop{
        let page=db.snapshot_page(&epoch,seq,&after,2048).unwrap();
        seen+=page.entries.len();
        match page.next{Some(p)=>after=p,None=>break}
    }
    assert_eq!(seen,count);
    println!("METRIC paginated_records={} page_ms={}",seen,begin.elapsed().as_millis());
    let begin=Instant::now();
    assert_eq!(db.ranges().unwrap().groups.len(),256);
    println!("METRIC digest_ms={}",begin.elapsed().as_millis());
    let retained:u64=db.db.query_row("SELECT COUNT(*) FROM changes",[],|r|r.get(0)).unwrap();
    assert!(retained<=cloudsync::index::RETENTION);
    db.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
    println!("METRIC index_bytes={}",fs::metadata(path).unwrap().len());
}
#[test]
#[ignore="real filesystem stress benchmark; configure CLOUDSYNC_BENCH_FILES"]
fn physical_file_tree(){
    let count=std::env::var("CLOUDSYNC_BENCH_FILES").ok().and_then(|n|n.parse::<usize>().ok()).unwrap_or(100_000);
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&t.path().join("state")).unwrap();
    let begin=Instant::now();
    for i in 0..count{if i%1000==0{fs::create_dir(root.join(format!("d{:06}",i/1000))).unwrap();}fs::write(root.join(format!("d{:06}/f{:07}",i/1000,i)),if i%1000==0{&b"data"[..]}else{&b""[..]}).unwrap();}
    println!("METRIC created_files={} create_ms={}",count,begin.elapsed().as_millis());
    let mut db=Index::open(&w.state.join("index.db"),&w.root).unwrap();let begin=Instant::now();
    db.observe_filesystem(&w,true).unwrap();
    let n:u64=db.db.query_row("SELECT COUNT(*) FROM content_paths",[],|r|r.get(0)).unwrap();assert_eq!(n,count as u64);
    println!("METRIC physical_files={} scan_ms={}",n,begin.elapsed().as_millis());
    // The first of these scans reads the files again that were just written.
    for pass in 1..=4{
        let begin=Instant::now();
        db.observe_filesystem(&w,false).unwrap();
        println!("METRIC physical_files={n} unchanged_pass={pass} scan_ms={}",begin.elapsed().as_millis());
    }
    let before=db.entry("d000000/f0000000").unwrap();
    fs::write(root.join("d000000/f0000000"),b"updated").unwrap();
    let begin=Instant::now();
    assert!(db.observe_paths(&w,std::collections::BTreeMap::from([("d000000/f0000000".into(),false)])).unwrap());
    println!("METRIC physical_files={} incremental_paths=1 update_ms={}",n,begin.elapsed().as_millis());
    let after=db.entry("d000000/f0000000").unwrap();
    assert_eq!(after.object_id,before.object_id);
    assert_eq!(after.hash,digest(b"updated"));
    assert_eq!(db.db.query_row("SELECT COUNT(*) FROM content_paths",[],|r|r.get::<_,u64>(0)).unwrap(),n);
}
