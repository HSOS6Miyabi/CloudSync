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

#[test]
fn interrupted_streaming_catalog_batch_rolls_back_before_publish(){
    type CatalogRows = (Vec<(String,String,i64)>,Vec<(String,String,i64,i64)>,Vec<(String,String)>);
    fn catalog_rows(db:&rusqlite::Connection)->CatalogRows{
        let manifests={
            let mut q=db.prepare("SELECT hash,manifest,created FROM content_manifests ORDER BY hash").unwrap();
            let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let chunks={
            let mut q=db.prepare("SELECT hash,file_hash,offset,len FROM content_chunks ORDER BY hash,file_hash,offset").unwrap();
            let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        let paths={
            let mut q=db.prepare("SELECT path,file_hash FROM content_paths ORDER BY path").unwrap();
            let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?))).unwrap();
            rows.collect::<rusqlite::Result<Vec<_>>>().unwrap()
        };
        (manifests,chunks,paths)
    }

    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&t.path().join("state")).unwrap();
    let index=w.state.join("index.db");
    fs::write(root.join("original"),b"ordinary original bytes").unwrap();
    fs::write(root.join("neighbor"),b"ordinary unrelated bytes").unwrap();
    let mut db=Index::open(&index,&w.root).unwrap();
    db.observe_filesystem(&w,true).unwrap();
    let old=db.local_entries().unwrap();
    let seq=db.seq().unwrap();
    let epoch=db.epoch().unwrap();
    let checkpoint=db.history_checkpoint(seq).unwrap();
    let groups=db.ranges().unwrap().groups;
    let baseline=catalog_rows(&db.db);
    assert_eq!(old.len(),2);
    assert_eq!(baseline.0.len(),2);
    assert_eq!(baseline.2.len(),2);

    let mut fresh=Vec::new();
    let mut hashes=std::collections::BTreeSet::new();
    for i in 0..128{
        let name=format!("ordinary-{i:03}.txt");
        let bytes=format!("independent ordinary file {i:03}").into_bytes();
        let mf=manifest(&bytes[..]).unwrap();
        assert!(mf.valid());
        assert!(hashes.insert(mf.hash.clone()));
        assert!(!baseline.0.iter().any(|r|r.0==mf.hash));
        fs::write(root.join(&name),&bytes).unwrap();
        fresh.push((name,bytes,mf));
    }
    let chunk_count:usize=fresh.iter().map(|(_,_,mf)|mf.chunks.len()).sum();

    // The 128th ordinary content manifest must flush a real catalog batch
    // inside the current scan transaction, before namespace publication.
    // Interrupt ordinary enumeration only after directly observing that batch.
    let interrupted=db.observe_stream(|tx,visit|{
        for (name,_,expected) in &fresh{
            let (entry,mf)=w.inspect_content(name,None,true,true,true)?;
            assert_eq!(mf.as_ref(),Some(expected));
            visit(name.clone(),entry,mf)?;
        }
        let staged=catalog_rows(tx);
        assert_eq!(staged.0.len(),baseline.0.len()+fresh.len());
        assert_eq!(staged.1.len(),baseline.1.len()+chunk_count);
        assert_eq!(staged.2,baseline.2);
        for (_,_,mf) in &fresh{
            assert_eq!(cloudsync::catalog::manifest_for(tx,&mf.hash)?,Some(mf.clone()));
        }
        anyhow::bail!("ordinary interrupted enumeration after catalog batch")
    });
    assert_eq!(interrupted.unwrap_err().to_string(),"ordinary interrupted enumeration after catalog batch");
    assert_eq!(db.epoch().unwrap(),epoch);
    assert_eq!(db.seq().unwrap(),seq);
    assert_eq!(db.history_checkpoint(seq).unwrap(),checkpoint);
    assert_eq!(db.local_entries().unwrap(),old);
    assert_eq!(db.ranges().unwrap().groups,groups);
    assert_eq!(catalog_rows(&db.db),baseline);
    assert_eq!(fs::read(root.join("original")).unwrap(),b"ordinary original bytes");
    assert_eq!(fs::read(root.join("neighbor")).unwrap(),b"ordinary unrelated bytes");
    for (name,bytes,_) in &fresh{assert_eq!(&fs::read(root.join(name)).unwrap(),bytes);}

    drop(db);
    let mut db=Index::open(&index,&w.root).unwrap();
    assert_eq!(db.epoch().unwrap(),epoch);
    assert_eq!(db.seq().unwrap(),seq);
    assert_eq!(db.history_checkpoint(seq).unwrap(),checkpoint);
    assert_eq!(db.local_entries().unwrap(),old);
    assert_eq!(db.ranges().unwrap().groups,groups);
    assert_eq!(catalog_rows(&db.db),baseline);

    // A subsequent complete ordinary filesystem scan may publish the files.
    assert!(db.observe_filesystem(&w,true).unwrap());
    assert_eq!(db.epoch().unwrap(),epoch);
    assert_eq!(db.seq().unwrap(),seq+fresh.len() as u64);
    assert_eq!(db.history_checkpoint(seq).unwrap(),checkpoint);
    let after=db.local_entries().unwrap();
    assert_eq!(after.len(),old.len()+fresh.len());
    for (name,entry) in &old{assert_eq!(after.get(name),Some(entry));}
    let published=catalog_rows(&db.db);
    assert_eq!(published.0.len(),baseline.0.len()+fresh.len());
    assert_eq!(published.1.len(),baseline.1.len()+chunk_count);
    assert_eq!(published.2.len(),baseline.2.len()+fresh.len());
    assert!(baseline.0.iter().all(|r|published.0.contains(r)));
    assert!(baseline.1.iter().all(|r|published.1.contains(r)));
    assert!(baseline.2.iter().all(|r|published.2.contains(r)));
    for (name,bytes,mf) in &fresh{
        let entry=after.get(name).unwrap();
        assert_eq!(entry.hash,mf.hash);
        assert_eq!(entry.size,mf.size);
        assert_eq!(cloudsync::catalog::manifest_for(&db.db,&mf.hash).unwrap(),Some(mf.clone()));
        assert!(published.2.contains(&(name.clone(),mf.hash.clone())));
        for chunk in &mf.chunks{
            assert!(published.1.contains(&(chunk.hash.clone(),mf.hash.clone(),chunk.offset as i64,chunk.len as i64)));
        }
        assert_eq!(&fs::read(root.join(name)).unwrap(),bytes);
    }
    assert_eq!(fs::read(root.join("original")).unwrap(),b"ordinary original bytes");
    assert_eq!(fs::read(root.join("neighbor")).unwrap(),b"ordinary unrelated bytes");
    assert_eq!(db.ranges().unwrap().groups,summaries(&db.snapshot().unwrap().entries));
}
