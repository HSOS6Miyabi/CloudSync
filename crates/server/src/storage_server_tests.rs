//! A test of the storage policy that needs the complete server. The policy itself
//! is in cloudsync-engine.
pub use cloudsync_engine::storage::*;
#[cfg(all(test,windows))]
use {anyhow::{ensure,Context,Result},cloudsync_base::model::{digest,file_key,manifest},rusqlite::{params,Connection},std::{fs::{self,File},path::Path}};

#[cfg(all(test,windows))]
#[tokio::test]
async fn history_prune_four_classes_verify_originals_quota_index_and_restart()->Result<()>{
    use cloudsync_engine::index::Mutation;
    use crate::server::{Missing,Server,Upload};
    use axum::{body::{to_bytes,Body},http::{Method,Request,StatusCode},Router};
    use std::io::{Read,Seek,SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    use tower::ServiceExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;

    const TOK:&str="disposable-wave29-e1-history-token";
    async fn req(app:&Router,method:Method,uri:&str,data:Vec<u8>)->(StatusCode,Vec<u8>){
        let r=app.clone().oneshot(Request::builder().method(method).uri(uri)
            .header("authorization",format!("Bearer {TOK}"))
            .header("content-type","application/json")
            .body(Body::from(data)).unwrap()).await.unwrap();
        (r.status(),to_bytes(r.into_body(),8*1024*1024).await.unwrap().to_vec())
    }
    async fn put_version(s:&Server,app:&Router,tag:&str,path:&str,bytes:&[u8])->Result<()>{
        let (epoch,basis)={
            let db=s.db.lock().unwrap();
            let cur=db.entry(path)?;
            (db.epoch()?,if cur.exists(){cur.revision}else{0})
        };
        let mf=manifest(bytes)?;
        let m=Mutation{id:digest(format!("e1-{tag}-{path}").as_bytes()),path:path.into(),epoch,basis,entry:mf.entry()};
        let (st,body)=req(app,Method::POST,"/v1/upload",serde_json::to_vec(&Upload{mutation:m.clone(),manifest:mf.clone()})?).await;
        ensure!(st.is_success(),"upload init failed for {path}");
        let missing:Missing=serde_json::from_slice(&body)?;
        for idx in missing.missing{
            let c=&mf.chunks[idx];
            let chunk=bytes[c.offset as usize..c.offset as usize+c.len as usize].to_vec();
            let (cs,_)=req(app,Method::PUT,&format!("/v1/upload/chunk?id={}&index={idx}",m.id),chunk).await;
            ensure!(cs==StatusCode::NO_CONTENT,"chunk upload failed for {path}");
        }
        let (cs,_)=req(app,Method::POST,"/v1/commit",serde_json::to_vec(&m)?).await;
        ensure!(cs==StatusCode::OK,"commit failed for {path}");
        Ok(())
    }
    fn check_sqlite_integrity(conn:&Connection)->Result<()>{
        let ic:String=conn.query_row("PRAGMA main.integrity_check",[],|r|r.get(0))?;
        ensure!(ic=="ok","SQLite integrity_check failed: {ic}");
        let fk_issues:i64=conn.query_row("SELECT COUNT(*) FROM pragma_foreign_key_check",[],|r|r.get(0))?;
        ensure!(fk_issues==0,"SQLite foreign_key_check issues: {fk_issues}");
        Ok(())
    }

    let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    let s=Server::open_with_policy(&root,&state,TOK.into(),Policy::default())?;
    let app=s.router();

    put_version(&s,&app,"v1","locked_read.bin",b"locked-r-v1").await?;
    put_version(&s,&app,"v2","locked_read.bin",b"locked-r-live-v2").await?;

    put_version(&s,&app,"v1","locked_reader.bin",b"locked-d-v1").await?;
    put_version(&s,&app,"v2","locked_reader.bin",b"locked-d-live-v2").await?;

    put_version(&s,&app,"v1","changed_same.bin",b"chg-same-v1").await?;
    put_version(&s,&app,"v2","changed_same.bin",b"chg-same-live-v2").await?;

    put_version(&s,&app,"v1","changed_size.bin",b"chg-size-v1").await?;
    put_version(&s,&app,"v2","changed_size.bin",b"chg-size-live-v2").await?;

    put_version(&s,&app,"v1","reclaimable.bin",b"reclaim-v1").await?;
    put_version(&s,&app,"v2","reclaimable.bin",b"reclaim-mid-v2!").await?;
    put_version(&s,&app,"v3","reclaimable.bin",b"reclaim-live-v3").await?;

    put_version(&s,&app,"v1","neighbor.bin",b"neighbor-hist-v1").await?;
    put_version(&s,&app,"v2","neighbor.bin",b"neighbor-live-v2").await?;

    put_version(&s,&app,"v1","untouched.bin",b"untouched-live").await?;

    let live_expected:[(&str,&[u8]);7]=[
        ("locked_read.bin",b"locked-r-live-v2"),
        ("locked_reader.bin",b"locked-d-live-v2"),
        ("changed_same.bin",b"chg-same-live-v2"),
        ("changed_size.bin",b"chg-size-live-v2"),
        ("reclaimable.bin",b"reclaim-live-v3"),
        ("neighbor.bin",b"neighbor-live-v2"),
        ("untouched.bin",b"untouched-live"),
    ];
    let mut live_keys=std::collections::BTreeMap::new();
    for (name,bytes) in live_expected{
        let p=root.join(name);
        ensure!(fs::read(&p)?==bytes,"initial live bytes mismatch for {name}");
        let k=file_key(&p,&fs::symlink_metadata(&p)?);
        ensure!(!k.is_empty(),"missing live file_key for {name}");
        live_keys.insert(name.to_string(),k);
    }

    // Each of the 7 overwrites produces an independent history archive (85 B total in history_bytes)
    // plus its separate transaction rollback object (85 B total in unmanaged_bytes), which prune_history must leave untouched.
    let (id_locked_r,id_locked_d,id_chg_same,id_chg_size,id_reclaim_v1,id_reclaim_v2_nb,id_neighbor_v1)={
        let db=s.db.lock().unwrap();
        let one=|p:&str|->Result<String>{
            let v=list(&db,Some(p),None,8)?;ensure!(v.len()==1,"expected 1 history row for {p}");Ok(v[0].id.clone())
        };
        let lr=one("locked_read.bin")?;
        let ld=one("locked_reader.bin")?;
        let cs=one("changed_same.bin")?;
        let cz=one("changed_size.bin")?;
        let nb=one("neighbor.bin")?;
        let rec=list(&db,Some("reclaimable.bin"),None,8)?;
        ensure!(rec.len()==2,"expected 2 history rows for reclaimable.bin");
        let (r_v1,r_v2)=if rec[0].entry.size==10{(rec[0].id.clone(),rec[1].id.clone())}else{(rec[1].id.clone(),rec[0].id.clone())};
        for (id,ts) in [(&lr,10i64),(&ld,11),(&cs,20),(&cz,21),(&r_v1,30),(&r_v2,40),(&nb,41)]{
            db.db.execute("UPDATE main.history SET created=?1 WHERE id=?2",params![ts,id])?;
        }
        let u=usage(&s.w,&db)?;
        ensure!(u.live_bytes==109&&u.history_bytes==85&&u.staging_bytes==0&&u.unmanaged_bytes==85,
            "initial usage mismatch: live={} hist={} stage={} unmgd={}",u.live_bytes,u.history_bytes,u.staging_bytes,u.unmanaged_bytes);
        check_sqlite_integrity(&db.db)?;
        (lr,ld,cs,cz,r_v1,r_v2,nb)
    };

    let p_locked_r=s.w.work.join(format!("retired-{id_locked_r}"));
    let p_locked_d=s.w.work.join(format!("retired-{id_locked_d}"));
    let p_chg_same=s.w.work.join(format!("retired-{id_chg_same}"));
    let p_chg_size=s.w.work.join(format!("retired-{id_chg_size}"));
    let p_reclaim_v1=s.w.work.join(format!("retired-{id_reclaim_v1}"));
    let p_reclaim_v2_nb=s.w.work.join(format!("retired-{id_reclaim_v2_nb}"));
    let p_neighbor_v1=s.w.work.join(format!("retired-{id_neighbor_v1}"));

    fs::write(&p_chg_same,b"chg-MUTATED")?;
    fs::write(&p_chg_size,b"chg-MUTATED-18BYTE")?;

    let k_locked_r=file_key(&p_locked_r,&fs::symlink_metadata(&p_locked_r)?);
    let k_locked_d=file_key(&p_locked_d,&fs::symlink_metadata(&p_locked_d)?);
    let k_chg_same=file_key(&p_chg_same,&fs::symlink_metadata(&p_chg_same)?);
    let k_chg_size=file_key(&p_chg_size,&fs::symlink_metadata(&p_chg_size)?);
    let k_reclaim_v2_nb=file_key(&p_reclaim_v2_nb,&fs::symlink_metadata(&p_reclaim_v2_nb)?);
    let k_neighbor_v1=file_key(&p_neighbor_v1,&fs::symlink_metadata(&p_neighbor_v1)?);

    let held_read=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&p_locked_r)?;
    let mut held_reader=File::open(&p_locked_d)?;

    let policy_75=Policy{history_days:36500,history_bytes:75,..Default::default()};
    {
        let db=s.db.lock().unwrap();
        ensure!(prune_history(&s.w,&db,&policy_75)?==1,"expected exact 1 normal reclaimable archive pruned");
    }

    let verify_six_state=|srv:&Server|->Result<()>{
        for (name,bytes) in live_expected{
            let p=root.join(name);
            ensure!(fs::read(&p)?==bytes&&file_key(&p,&fs::symlink_metadata(&p)?)==live_keys[name],"live original changed for {name}");
        }
        ensure!(fs::symlink_metadata(&p_reclaim_v1).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"reclaimable archive still on disk");
        for (p,bytes,k) in [
            (&p_locked_r,&b"locked-r-v1"[..],&k_locked_r),
            (&p_locked_d,&b"locked-d-v1"[..],&k_locked_d),
            (&p_chg_same,&b"chg-MUTATED"[..],&k_chg_same),
            (&p_chg_size,&b"chg-MUTATED-18BYTE"[..],&k_chg_size),
            (&p_reclaim_v2_nb,&b"reclaim-mid-v2!"[..],&k_reclaim_v2_nb),
            (&p_neighbor_v1,&b"neighbor-hist-v1"[..],&k_neighbor_v1),
        ]{
            ensure!(fs::read(p)?==bytes&&file_key(p,&fs::symlink_metadata(p)?)==*k,"retained archive bytes or file_key changed");
        }
        let db=srv.db.lock().unwrap();
        let u=usage(&srv.w,&db)?;
        ensure!(u.live_bytes==109&&u.history_bytes==75&&u.staging_bytes==0&&u.unmanaged_bytes==85,"quota accounting mismatch after 6-archive prune");
        let rows=list(&db,None,None,32)?;
        let actual_ids:Vec<String>=rows.iter().map(|v|v.id.clone()).collect();
        let expected_ids=vec![
            id_neighbor_v1.clone(),
            id_reclaim_v2_nb.clone(),
            id_chg_size.clone(),
            id_chg_same.clone(),
            id_locked_d.clone(),
            id_locked_r.clone(),
        ];
        ensure!(actual_ids==expected_ids,"indexed history rows mismatch after 6-archive prune");
        ensure!(version(&db,&id_reclaim_v1).is_err(),"pruned history row still present in index");
        for (name,bytes) in live_expected{
            let e=db.entry(name)?;
            ensure!(e.exists()&&e.size==bytes.len() as u64&&e.hash==digest(bytes),"indexed live entry mismatch for {name}");
        }
        check_sqlite_integrity(&db.db)?;
        Ok(())
    };
    verify_six_state(&s)?;
    held_reader.seek(SeekFrom::Start(0))?;
    let mut reader_buf=Vec::new();held_reader.read_to_end(&mut reader_buf)?;
    ensure!(reader_buf==b"locked-d-v1","active reader handle lost bytes during prune");

    // Restart 1 while locks remain held
    drop(app);drop(s);
    let s=Server::open_with_policy(&root,&state,TOK.into(),policy_75.clone())?;
    let app=s.router();
    verify_six_state(&s)?;
    let (us,ub)=req(&app,Method::GET,"/v1/usage",vec![]).await;
    ensure!(us==StatusCode::OK,"usage endpoint failed after restart 1");
    let http_usage:Usage=serde_json::from_slice(&ub)?;
    ensure!(http_usage.live_bytes==109&&http_usage.history_bytes==75&&http_usage.staging_bytes==0&&http_usage.unmanaged_bytes==85,"HTTP usage mismatch after restart 1");
    for (id,expected) in [(&id_reclaim_v2_nb,&b"reclaim-mid-v2!"[..]),(&id_neighbor_v1,&b"neighbor-hist-v1"[..])]{
        let (st,b)=req(&app,Method::GET,&format!("/v1/history/file?id={id}"),vec![]).await;
        ensure!(st==StatusCode::OK&&b==expected,"neighbor history download failed after restart 1");
    }
    for bad_id in [&id_chg_same,&id_chg_size,&id_reclaim_v1]{
        let (st,_)=req(&app,Method::GET,&format!("/v1/history/file?id={bad_id}"),vec![]).await;
        ensure!(!st.is_success(),"corrupted or pruned history unexpectedly served");
    }

    // Release both held handles and perform Restart 2 with tighter budget 53 (= 75 - 11 - 11)
    drop(held_read);drop(held_reader);
    drop(app);drop(s);
    let policy_53=Policy{history_days:36500,history_bytes:53,..Default::default()};
    let s=Server::open_with_policy(&root,&state,TOK.into(),policy_53.clone())?;
    let app=s.router();
    ensure!(fs::symlink_metadata(&p_locked_r).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unlocked archive r remained after restart 2");
    ensure!(fs::symlink_metadata(&p_locked_d).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unlocked archive d remained after restart 2");
    for (p,bytes,k) in [
        (&p_chg_same,&b"chg-MUTATED"[..],&k_chg_same),
        (&p_chg_size,&b"chg-MUTATED-18BYTE"[..],&k_chg_size),
        (&p_reclaim_v2_nb,&b"reclaim-mid-v2!"[..],&k_reclaim_v2_nb),
        (&p_neighbor_v1,&b"neighbor-hist-v1"[..],&k_neighbor_v1),
    ]{
        ensure!(fs::read(p)?==bytes&&file_key(p,&fs::symlink_metadata(p)?)==*k,"retained archive altered after restart 2");
    }
    {
        let db=s.db.lock().unwrap();
        let u=usage(&s.w,&db)?;
        ensure!(u.live_bytes==109&&u.history_bytes==53&&u.staging_bytes==0&&u.unmanaged_bytes==85,"quota mismatch after restart 2");
        let rows=list(&db,None,None,32)?;
        let ids:Vec<String>=rows.iter().map(|v|v.id.clone()).collect();
        ensure!(ids==vec![id_neighbor_v1.clone(),id_reclaim_v2_nb.clone(),id_chg_size.clone(),id_chg_same.clone()],"index rows mismatch after restart 2");
        ensure!(prune_history(&s.w,&db,&policy_53)?==0,"settled budget pruned again after restart 2");
        check_sqlite_integrity(&db.db)?;
    }

    // Verify retained neighbor history executes end-to-end restore after pruning & restarts
    let (epoch,basis)={let db=s.db.lock().unwrap();(db.epoch()?,db.entry("neighbor.bin")?.revision)};
    let restore_body=serde_json::json!({
        "id": id_neighbor_v1,
        "operation": digest(b"e1-post-restart-restore-neighbor"),
        "epoch": epoch,
        "basis": basis,
        "path": "neighbor.bin"
    });
    let (rs,_)=req(&app,Method::POST,"/v1/history/restore",serde_json::to_vec(&restore_body)?).await;
    ensure!(rs==StatusCode::OK,"post-restart neighbor history restore failed");
    ensure!(fs::read(root.join("neighbor.bin"))?==b"neighbor-hist-v1","restored neighbor bytes mismatch");
    {
        let db=s.db.lock().unwrap();
        check_sqlite_integrity(&db.db)?;
    }

    drop(app);drop(s);t.disable_cleanup(false);Ok(())
}
