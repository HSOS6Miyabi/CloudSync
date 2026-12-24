#![cfg(windows)]
// Synthetic in-process Server only. This diagnostic intentionally keeps its own evidence.
use axum::{body::{to_bytes, Body}, http::{Method, Request, StatusCode}, Router};
use cloudsync::{cloud::file_id, index::Mutation, model::{digest, manifest, new_id, Entry},
                server::{Missing, Server, Upload}, storage::{Policy, Version}};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fs, io::{Read, Write}, os::windows::fs::MetadataExt, path::{Path, PathBuf}};
use tower::ServiceExt;

const AUTH: &str = "native-replace-diagnostic-synthetic-token";
const TARGET: &str = "target.bin";
const OLD: &[u8] = b"oldbytes";
const NEW: &[u8] = b"newcopy";
const RESERVE: &[u8] = b"unrelated-stage!";

fn ordinary(path: &Path) -> fs::Metadata {
    let m = fs::symlink_metadata(path).unwrap();
    assert_eq!(m.file_attributes() & 0x400, 0, "synthetic fixture reparse");
    m
}

fn retained_fixture() -> PathBuf {
    let p = PathBuf::from(std::env::var_os("CLOUDSYNC_NATIVE_REPLACE_DIAGNOSTIC_PARENT")
        .expect("explicit empty dedicated D: synthetic parent required"));
    assert!(p.is_absolute() && p.components().next().unwrap().as_os_str()
        .to_string_lossy().eq_ignore_ascii_case("D:"));
    for a in p.ancestors() { assert!(ordinary(a).is_dir()); }
    let canonical = p.canonicalize().unwrap();
    let text = canonical.to_string_lossy();
    let resolved = text.strip_prefix(r"\\?\").unwrap_or(text.as_ref());
    assert!(resolved.eq_ignore_ascii_case(p.to_string_lossy().as_ref()));
    assert!(p.read_dir().unwrap().next().is_none(), "runner must nominate fresh empty parent");
    let lab = p.join(format!("native-rdiag-{}", new_id()));
    fs::create_dir(&lab).unwrap(); // atomic no-reuse; no TempDir cleanup on panic
    assert!(ordinary(&lab).is_dir());
    eprintln!("NATIVE_REPLACE_DIAGNOSTIC {}", lab.display());
    lab
}

fn say(lab: &Path, name: &str, value: &impl Serialize) {
    assert!(ordinary(lab).is_dir());
    let mut f = fs::OpenOptions::new().create_new(true).write(true)
        .open(lab.join(name)).unwrap();
    serde_json::to_writer_pretty(&mut f, value).unwrap();
    f.write_all(b"\n").unwrap();
    f.sync_all().unwrap();
}

fn sha(bytes: &[u8]) -> String { format!("{:x}", Sha256::digest(bytes)) }

#[derive(Clone, Debug, Serialize)]
struct Physical {
    name: String,
    length: u64,
    sha256: Option<String>,
    physical_id: Option<String>,
    kind: &'static str,
    issue: Option<&'static str>,
}

fn inspect(p: &Path) -> Physical {
    let m = ordinary(p);
    let mut x = Physical {
        name: p.file_name().unwrap().to_str().unwrap().into(),
        length: m.len(), sha256: None, physical_id: file_id(p).ok(),
        kind: if m.is_dir() {"directory"} else {"file"}, issue: None,
    };
    if m.is_dir() { if x.physical_id.is_none() { x.issue = Some("directory_identity_unavailable"); } return x; }
    assert!(m.is_file(), "unexpected synthetic working object type");
    if m.len() > 1024 * 1024 { x.issue=Some("outside_fixture_byte_bound"); return x; }
    let read = fs::File::open(p).and_then(|f| {
        let mut bytes=Vec::new();f.take(1024 * 1024 + 1).read_to_end(&mut bytes)?;Ok(bytes)
    });
    match read {
        Ok(bytes) if bytes.len() as u64 == m.len() => x.sha256=Some(sha(&bytes)),
        Ok(_) => x.issue=Some("length_changed"),
        Err(_) => x.issue=Some("ordinary_read_unavailable"),
    }
    if x.physical_id.is_none() && x.issue.is_none() { x.issue=Some("file_identity_unavailable"); }
    x
}

fn inventory(work: &Path) -> Vec<Physical> {
    assert!(ordinary(work).is_dir());
    let mut files: Vec<_>=fs::read_dir(work).unwrap().map(|e|inspect(&e.unwrap().path())).collect();
    files.sort_by(|a,b|a.name.cmp(&b.name));
    files
}

async fn request(app: &Router, method: Method, path: &str, input: Vec<u8>) -> (StatusCode, Vec<u8>) {
    let res=app.clone().oneshot(Request::builder().method(method).uri(path)
        .header("authorization",format!("Bearer {AUTH}")).header("content-type","application/json")
        .body(Body::from(input)).unwrap()).await.unwrap();
    let status=res.status();
    (status,to_bytes(res.into_body(),64*1024).await.unwrap().to_vec())
}

async fn stage(app: &Router, m: &Mutation, bytes: &[u8]) {
    let mf=manifest(bytes).unwrap();
    let offer=serde_json::to_vec(&Upload {mutation:m.clone(),manifest:mf.clone()}).unwrap();
    let (status,body)=request(app,Method::POST,"/v1/upload",offer.clone()).await;
    assert_eq!(status,StatusCode::OK);
    let reply:Missing=serde_json::from_slice(&body).unwrap();
    assert!(reply.committed.is_none());
    for i in reply.missing {
        let c=&mf.chunks[i];let off=c.offset as usize;let end=off+c.len as usize;
        let uri=format!("/v1/upload/chunk?id={}&index={i}",m.id);
        assert_eq!(request(app,Method::PUT,&uri,bytes[off..end].to_vec()).await.0,StatusCode::NO_CONTENT);
    }
    let (status,body)=request(app,Method::POST,"/v1/upload",offer).await;
    assert_eq!(status,StatusCode::OK);
    let ready:Missing=serde_json::from_slice(&body).unwrap();
    assert!(ready.missing.is_empty() && ready.committed.is_none());
}

fn attributed(name: &str, original: &Physical, f: &Physical, v: &Version, r: &Mutation, m: &Mutation) -> &'static str {
    let expected_history=format!("retired-{}",v.id);
    if name == expected_history { return "indexed_history_candidate"; }
    if name == format!("upload-{}",r.id) { return "uncommitted_reservation_data"; }
    if name == format!("upload-{}.json",r.id) { return "uncommitted_reservation_manifest"; }
    if name == format!("upload-{}",m.id) || name == format!("upload-{}.json",m.id) {
        return "committed_upload_artifact_still_present";
    }
    if let Some(id)=name.strip_prefix("retired-") {
        if id.len()==32 && id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())
            && original.physical_id.is_some() && f.physical_id==original.physical_id
            && f.length==original.length && f.sha256==original.sha256
            && digest(format!("cloudsync-independent-history-v1:{id}").as_bytes())
                 .get(..32)==Some(v.id.as_str()) {
            return "original_rollback_exact_identity_and_history_derivation";
        }
    }
    "unclassified_or_other_accounted_environment"
}

#[tokio::test]
#[ignore = "separate explicit disposable-D diagnostic; writes retained synthetic evidence"]
async fn ordinary_replace_capture_physical_rollback_and_receipt() {
    let lab=retained_fixture();
    let root=lab.join("root");let state=lab.join("idx");fs::create_dir(&root).unwrap();
    fs::write(root.join(TARGET),OLD).unwrap();fs::write(root.join("neighbor.bin"),b"neighbor").unwrap();
    let policy=Policy {workspace_bytes:64,staging_bytes:16,..Policy::default()};
    let s=Server::open_with_policy(&root,&state,AUTH.into(),policy.clone()).unwrap();let app=s.router();
    let original=inspect(&root.join(TARGET));
    assert_eq!(original.sha256.as_deref(),Some(sha(OLD).as_str()));assert!(original.physical_id.is_some());
    let (before,epoch,prior)={
        let db=s.db.lock().unwrap();assert!(db.pending().unwrap().is_none());
        (db.seq().unwrap(),db.epoch().unwrap(),db.entry(TARGET).unwrap())
    };
    let m=Mutation {id:digest(b"quota-restore-replace"),path:TARGET.into(),epoch:epoch.clone(),
        basis:prior.revision,entry:manifest(NEW).unwrap().entry()};
    say(&lab,"00-before.json",&serde_json::json!({"original":&original,"base_seq":before,
        "prior":&prior,"mutation":&m,"work":inventory(&s.w.work)}));
    stage(&app,&m,NEW).await;
    say(&lab,"01-staged.json",&inventory(&s.w.work));
    let (status,body)=request(&app,Method::POST,"/v1/commit",serde_json::to_vec(&m).unwrap()).await;
    say(&lab,"02-commit-http.json",&serde_json::json!({"http_status":status.as_u16(),
        "reply_sha256":sha(&body),"work":inventory(&s.w.work)}));
    assert_eq!(status,StatusCode::OK);
    let accepted:Entry=serde_json::from_slice(&body).unwrap();
    let fresh=inspect(&root.join(TARGET));
    assert_eq!(fresh.sha256.as_deref(),Some(sha(NEW).as_str()));
    assert!(fresh.physical_id.is_some() && fresh.physical_id != original.physical_id);
    let (status,body)=request(&app,Method::GET,"/v1/history?path=target.bin",vec![]).await;
    assert_eq!(status,StatusCode::OK);
    let rows:Vec<Version>=serde_json::from_slice(&body).unwrap();assert_eq!(rows.len(),1);
    let v=&rows[0];assert_eq!(v.entry.hash,digest(OLD));
    let history_path=format!("/v1/history/file?id={}",v.id);
    assert_eq!(request(&app,Method::GET,&history_path,vec![]).await,(StatusCode::OK,OLD.to_vec()));
    let history=inspect(&s.w.work.join(format!("retired-{}",v.id)));
    assert_eq!(history.sha256.as_deref(),Some(sha(OLD).as_str()));
    assert!(history.physical_id.is_some() && history.physical_id != original.physical_id && history.physical_id!=fresh.physical_id);
    let reserve=Mutation {id:digest(b"quota-restore-legitimate-staging"),path:"capacity.bin".into(),epoch,
        basis:0,entry:manifest(RESERVE).unwrap().entry()};
    let snapshot=|s:&Server| {
        let d=s.db.lock().unwrap();
        let files=inventory(&s.w.work);
        let classified:Vec<_>=files.iter().map(|f| serde_json::json!({"physical":f,
            "relationship":attributed(&f.name,&original,f,v,&reserve,&m)})).collect();
        serde_json::json!({"files":classified,"visible":inspect(&root.join(TARGET)),
             "history":&history,"history_id":&v.id,"receipt":d.receipt(&m).unwrap(),
             "reserve_receipt":d.receipt(&reserve).unwrap(),"seq":d.seq().unwrap(),"pending":d.pending().unwrap(),
             "rollback_matches":files.iter().filter(|f|attributed(&f.name,&original,f,v,&reserve,&m)
                  =="original_rollback_exact_identity_and_history_derivation").count(),
             "old_prefix_count":files.iter().filter(|f|["retired-","restore-","upload-"].iter()
                  .any(|p|f.name.starts_with(*p))).count()})
    };
    let committed=snapshot(&s);
    say(&lab,"03-committed-proof.json",&committed);
    assert_eq!(committed["receipt"],serde_json::to_value(&accepted).unwrap());
    assert_eq!(committed["seq"],before+1);assert!(committed["pending"].is_null());

    // Replicate the first quota test's setup only; never send a restore or commit the reserve.
    stage(&app,&reserve,RESERVE).await;
    let staged=snapshot(&s);
    say(&lab,"04-after-ordinary-reservation.json",&staged);
    assert_eq!(staged["receipt"],committed["receipt"]);assert_eq!(staged["seq"],before+1);
    assert!(staged["pending"].is_null() && staged["reserve_receipt"].is_null());
    let stage_path=s.w.work.join(format!("upload-{}",reserve.id));
    let info_path=s.w.work.join(format!("upload-{}.json",reserve.id));
    assert_eq!(inspect(&stage_path).sha256.as_deref(),Some(sha(RESERVE).as_str()));
    let actual_offer:Upload=serde_json::from_slice(&fs::read(info_path).unwrap()).unwrap();
    assert_eq!(serde_json::to_vec(&actual_offer.mutation).unwrap(),serde_json::to_vec(&reserve).unwrap());
    drop(app);drop(s);

    let s=Server::open_with_policy(&root,&state,AUTH.into(),policy).unwrap();let app=s.router();
    let reopened=snapshot(&s);
    say(&lab,"05-reopened-proof.json",&reopened);
    assert_eq!(reopened["receipt"],committed["receipt"]);
    assert_eq!(reopened["seq"],before+1);assert!(reopened["pending"].is_null() && reopened["reserve_receipt"].is_null());
    assert_eq!(request(&app,Method::GET,&history_path,vec![]).await,(StatusCode::OK,OLD.to_vec()));
    assert_eq!(inspect(&s.w.work.join(format!("retired-{}",v.id))).physical_id,history.physical_id);
    assert_eq!(inspect(&root.join(TARGET)).physical_id,fresh.physical_id);
    for (nm,p) in [("committed",&committed),("staged",&staged),("reopened",&reopened)] {
        eprintln!("NATIVE_REPLACE_OBSERVED stage={nm} prefix_count={} paired_backup_count={}",
            p["old_prefix_count"],p["rollback_matches"]);
    }
    // A successful diagnostic means ordinary commit/identity gates passed and evidence is retained,
    // not that an orphan was found or disposal is safe. Unknown mappings stay unclassified.
}
