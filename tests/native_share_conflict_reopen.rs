#![cfg(windows)]
// Existing Native Server Router/Index on one exclusively synthetic retained Windows fixture.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{cloud::file_id, index::Mutation, model::{digest, manifest, new_id, Entry},
    server::{Missing, Server, Upload}, storage::Version};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fs, io::Write, os::windows::fs::{MetadataExt,OpenOptionsExt}, path::{Path,PathBuf}};
use tower::ServiceExt;
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};

const TOKEN:&str="native-local-sharing-synthetic-fixture";
const NAME:&str="visible.bin";
const OLD:&[u8]=b"before-window-original";
const NEW:&[u8]=b"after-window-replacement";
const NEIGHBOR:&[u8]=b"untouched-neighbor";

fn ordinary(p:&Path)->fs::Metadata{
    let m=fs::symlink_metadata(p).unwrap();
    assert_eq!(m.file_attributes()&0x400,0,"owned fixture reparse refused");m
}
fn root_of_run()->PathBuf{
    let root=PathBuf::from(std::env::var_os("CLOUDSYNC_LOCAL_SHARING_RECOVERY_PARENT")
        .expect("explicit newly empty synthetic D: working parent required"));
    assert!(root.is_absolute() && root.components().next().unwrap().as_os_str()
        .to_string_lossy().eq_ignore_ascii_case("D:"));
    for p in root.ancestors(){assert!(ordinary(p).is_dir());}
    let resolved=root.canonicalize().unwrap();
    let displayed=resolved.to_string_lossy();
    assert!(displayed.strip_prefix(r"\\?\").unwrap_or(displayed.as_ref())
        .eq_ignore_ascii_case(root.to_string_lossy().as_ref()));
    assert!(root.read_dir().unwrap().next().is_none());
    let run=root.join(format!("native-share-reopen-{}",new_id()));
    fs::create_dir(&run).unwrap(); // no RAII cleanup; preserve this exact synthetic root
    assert!(ordinary(&run).is_dir());
    eprintln!("NATIVE_LOCAL_SHARING_FIXTURE {}",run.display());
    run
}
fn write_evidence(d:&Path,n:&str,o:&impl Serialize){
    assert!(ordinary(d).is_dir());
    let mut f=fs::OpenOptions::new().create_new(true).write(true).open(d.join(n)).unwrap();
    serde_json::to_writer_pretty(&mut f,o).unwrap();f.write_all(b"\n").unwrap();f.sync_all().unwrap();
}
fn sha(b:&[u8])->String{format!("{:x}",Sha256::digest(b))}
#[derive(Debug, PartialEq, Eq, Serialize)]
struct Proof{identity:String,bytes:u64,sha256:String}
fn read_proof(p:&Path,contents:&[u8])->Proof{
    let m=ordinary(p);
    assert!(m.is_file() && m.len()<=1024);
    let id=file_id(p).unwrap();let data=fs::read(p).unwrap();
    assert_eq!(data,contents);assert_eq!(file_id(p).unwrap(),id);
    assert_eq!(ordinary(p).len(),m.len());
    Proof{identity:id,bytes:m.len(),sha256:sha(&data)}
}

async fn request(app:&Router,m:Method,path:&str,data:Vec<u8>)->(StatusCode,Vec<u8>){
    let response=app.clone().oneshot(Request::builder().method(m).uri(path)
        .header("authorization",format!("Bearer {TOKEN}")).header("content-type","application/json")
        .body(Body::from(data)).unwrap()).await.unwrap();
    let status=response.status();
    (status,to_bytes(response.into_body(),64*1024).await.unwrap().to_vec())
}
async fn stage(app:&Router,m:&Mutation){
    let mf=manifest(NEW).unwrap();
    let offer=serde_json::to_vec(&Upload{mutation:m.clone(),manifest:mf.clone()}).unwrap();
    let (status,b)=request(app,Method::POST,"/v1/upload",offer.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let missing:Missing=serde_json::from_slice(&b).unwrap();assert!(missing.committed.is_none());
    for i in missing.missing {
       let c=&mf.chunks[i];let at=c.offset as usize;let end=at+c.len as usize;
       assert_eq!(request(app,Method::PUT,&format!("/v1/upload/chunk?id={}&index={i}",m.id),
           NEW[at..end].to_vec()).await.0,StatusCode::NO_CONTENT);
    }
    let (status,b)=request(app,Method::POST,"/v1/upload",offer).await;
    assert_eq!(status,StatusCode::OK);
    let complete:Missing=serde_json::from_slice(&b).unwrap();
    assert!(complete.missing.is_empty() && complete.committed.is_none());
}
async fn history(app:&Router)->Vec<Version>{
    let (status,b)=request(app,Method::GET,"/v1/history?path=visible.bin",vec![]).await;
    assert_eq!(status,StatusCode::OK);serde_json::from_slice(&b).unwrap()
}

#[tokio::test]
#[ignore = "explicit retained synthetic D: fixture and ordinary Windows handle fault"]
async fn native_rename_share_conflict_keeps_old_and_recovers_after_normal_reopen(){
    let lab=root_of_run();
    let root=lab.join("root");let index=lab.join("idx");fs::create_dir(&root).unwrap();
    let target=root.join(NAME);let neighbor=root.join("neighbor.bin");
    fs::write(&target,OLD).unwrap();fs::write(&neighbor,NEIGHBOR).unwrap();
    let s=Server::open(&root,&index,TOKEN.into()).unwrap();let app=s.router();
    let prior=read_proof(&target,OLD);let other=read_proof(&neighbor,NEIGHBOR);
    let neighbor_mtime=ordinary(&neighbor).modified().unwrap();
    assert!(history(&app).await.is_empty());
    let (seq,epoch,prior_entry)={
        let db=s.db.lock().unwrap();assert!(db.pending().unwrap().is_none());
        (db.seq().unwrap(),db.epoch().unwrap(),db.entry(NAME).unwrap())
    };
    let m=Mutation{id:digest(b"ordinary-share-window-replacement"),path:NAME.into(),
        epoch:epoch.clone(),basis:prior_entry.revision,entry:manifest(NEW).unwrap().entry()};
    stage(&app,&m).await;
    let stage_file=s.w.work.join(format!("upload-{}",m.id));
    let original_stage=read_proof(&stage_file,NEW);
    write_evidence(&lab,"00-staged-before-fault.json",&serde_json::json!({
        "seq":seq,"epoch":&epoch,"prior":&prior,"neighbor":&other,"staged":&original_stage,
        "operation":&m.id
    }));

    // Another ordinary reader can still read this same self-owned visible regular file.
    // It does not share rename/delete. No timing sleeps, mount, process kill or actual power fault.
    let open_reader=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&target).unwrap();
    assert_eq!(open_reader.metadata().unwrap().len(),OLD.len() as u64);
    assert_eq!(read_proof(&target,OLD),prior);
    let payload=serde_json::to_vec(&m).unwrap();
    let (status,response)=request(&app,Method::POST,"/v1/commit",payload.clone()).await;
    let pending={
        let db=s.db.lock().unwrap();
        let state=db.pending().unwrap();
        write_evidence(&lab,"01-commit-failure-observed.json",&serde_json::json!({
            "http_status":status.as_u16(),"response_sha256":sha(&response),"response":String::from_utf8_lossy(&response),
            "seq":db.seq().unwrap(),"pending":&state,"receipt":db.receipt(&m).unwrap()
        }));
        assert_eq!(status,StatusCode::CONFLICT);
        assert_eq!(db.seq().unwrap(),seq);
        assert_eq!(db.entry(NAME).unwrap(),prior_entry);
        assert!(db.receipt(&m).unwrap().is_none());
        state.expect("ordinary upload is journaled but rename not yet committed")
    };
    assert_eq!(serde_json::to_vec(pending.mutation.as_ref().unwrap()).unwrap(),payload);
    assert_eq!(pending.apply.path,NAME);
    assert_eq!(pending.apply.old.file_key,prior.identity);
    assert_eq!(pending.apply.old.hash,digest(OLD));
    assert_eq!(pending.apply.new.hash,digest(NEW));
    assert_eq!(pending.apply.stage,format!("upload-{}",m.id));
    let old_backup_id=pending.apply.backup.strip_prefix("retired-").unwrap();
    assert!(old_backup_id.len()==32 && old_backup_id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase()));
    let expected_history=digest(format!("cloudsync-independent-history-v1:{old_backup_id}").as_bytes())[..32].to_owned();
    let history_file=s.w.work.join(format!("retired-{expected_history}"));
    assert!(!s.w.work.join(&pending.apply.backup).exists(),"rename must not have moved original");
    let prepared=read_proof(&history_file,OLD);
    write_evidence(&lab,"02-phase-proved.json",&serde_json::json!({
        "journal_committed_receipt":false,"prepared_history_id":&expected_history,
        "prepared_history":&prepared,"original_visible":read_proof(&target,OLD),
        "stage_unchanged":read_proof(&stage_file,NEW)==original_stage,
        "native_original_rename_complete":false
    }));
    assert_ne!(prepared.identity,prior.identity);
    assert!(history(&app).await.is_empty(),"prepared bytes are not indexed history before commit");
    assert_eq!(read_proof(&target,OLD),prior);
    assert_eq!(read_proof(&stage_file,NEW),original_stage);
    assert_eq!(read_proof(&neighbor,NEIGHBOR),other);
    assert_eq!(ordinary(&neighbor).modified().unwrap(),neighbor_mtime);

    // Close both normal Server owners, then the ordinary reader whose handle denied rename.
    // Reopen does recovery through existing product code; never repair/reset/clear the DB.
    drop(app);drop(s);drop(open_reader);
    let s=Server::open(&root,&index,TOKEN.into()).unwrap();let app=s.router();
    let records=history(&app).await;
    let (reopened_seq,reopened_epoch,entry,receipt,pending_again)={
        let db=s.db.lock().unwrap();
        (db.seq().unwrap(),db.epoch().unwrap(),db.entry(NAME).unwrap(),db.receipt(&m).unwrap(),db.pending().unwrap())
    };
    write_evidence(&lab,"03-recovered.json",&serde_json::json!({
        "seq":reopened_seq,"epoch":&reopened_epoch,"entry":&entry,"receipt":&receipt,
        "pending":&pending_again,"history":&records,"visible":read_proof(&target,NEW),
        "independent_history":read_proof(&history_file,OLD)
    }));
    assert_eq!(reopened_epoch,epoch);assert_eq!(reopened_seq,seq+1);assert!(pending_again.is_none());
    assert_eq!(entry.hash,digest(NEW));assert_eq!(receipt,Some(entry.wire()));
    assert_eq!(records.len(),1);assert_eq!(records[0].id,expected_history);
    assert_eq!(records[0].entry,prior_entry.wire());
    assert_eq!(read_proof(&history_file,OLD),prepared);
    let fresh=read_proof(&target,NEW);
    assert_eq!(fresh.identity,original_stage.identity,"reopen must publish the actual pending stage, not a same-byte replacement");
    assert_eq!(fresh.sha256,original_stage.sha256);assert_eq!(fresh.bytes,original_stage.bytes);
    assert_ne!(fresh.identity,prior.identity);assert_ne!(fresh.identity,prepared.identity);
    assert_eq!(read_proof(&neighbor,NEIGHBOR),other);
    assert_eq!(ordinary(&neighbor).modified().unwrap(),neighbor_mtime);
    let (status,version)=request(&app,Method::GET,&format!("/v1/history/file?id={expected_history}"),vec![]).await;
    assert_eq!(status,StatusCode::OK);assert_eq!(version,OLD);
    let (status,data)=request(&app,Method::POST,"/v1/commit",payload).await;
    assert_eq!(status,StatusCode::OK);assert_eq!(serde_json::from_slice::<Entry>(&data).unwrap(),entry.wire());
    assert_eq!(history(&app).await.len(),1);
    let retried_history=history(&app).await;
    assert_eq!(retried_history.len(),1);assert_eq!(retried_history[0].id,expected_history);
    assert_eq!(retried_history[0].entry,prior_entry.wire());
    assert_eq!(read_proof(&target,NEW),fresh);
    assert_eq!(read_proof(&history_file,OLD),prepared);
    assert_eq!(read_proof(&neighbor,NEIGHBOR),other);
    assert_eq!(ordinary(&neighbor).modified().unwrap(),neighbor_mtime);
    let db=s.db.lock().unwrap();
    assert_eq!(db.seq().unwrap(),seq+1);assert!(db.pending().unwrap().is_none());
    let count:i64=db.db.query_row("SELECT count(*) FROM receipts WHERE id=?1",[&m.id],|row|row.get(0)).unwrap();
    assert_eq!(count,1);
    write_evidence(&lab,"04-single-publication.json",&serde_json::json!({
        "seq":seq+1,"receipt_count":count,"old_history_sha256":prepared.sha256,"result_sha256":fresh.sha256,
        "physical_ids_distinct":true,"same_epoch":true,"ordinary_reopen_only":true
    }));
}
