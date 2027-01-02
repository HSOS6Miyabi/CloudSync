//! Original Direct index admission receipt. It can authorize only an
//! explicitly selected first layout transition, never an ordinary write or
//! provider operation. One durable, monotonic consumption in the existing
//! state.db; no hot per-file metadata queries, no inferred empty legacy index.
#![cfg(windows)]
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::{Serialize,Deserialize};
use std::{fs::OpenOptions,os::windows::fs::OpenOptionsExt,path::Path};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};
use cloudsync_base::{model,model::Workspace};
use crate::{index::Index,processor_family_gate::VerifiedProcessorFamily};
use cloudsync_store::remote_store::Config;

const MODULE:&str="direct_initial_layout";
const VERSION:i64=1;
/// Same authenticated owner correlation used by live Direct management. Call
/// only after the exact remote owner marker was authenticated under the writer.
/// This digest is not a substitute for that remote authentication or a permit.
pub fn authenticated_owner_scope(epoch:&str,destination:&str,owner:&[u8])->Result<String>{
    let mut digest=blake3::Hasher::new();digest.update(b"CS/direct-authenticated-config-owner/v1");
    for v in [epoch.as_bytes(),destination.as_bytes(),owner]{
        digest.update(&u64::try_from(v.len())?.to_le_bytes());digest.update(v);
    }
    Ok(digest.finalize().to_hex().to_string())
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeIndexProof{
    native_id:String,
    epoch:String,
    owner_subject:String,
}
fn lower_hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn validate(p:&NativeIndexProof)->Result<()>{
    ensure!(p.native_id.split_once(':').is_some_and(|(a,b)|lower_hex(a,16)&&lower_hex(b,32))
        &&lower_hex(&p.epoch,32)&&lower_hex(&p.owner_subject,64),"invalid original Direct index evidence");
    Ok(())
}
impl NativeIndexProof{
    /// Caller is the actual Direct owner after authenticated remote marker
    /// verification. Independently qualify this actual connected native index.
    pub fn observe(w:&Workspace,index:&Index,authenticated_scope:&str)->Result<Self>{
        w.require_exclusive_owner()?;w.verify()?;
        ensure!(model::valid_hash(authenticated_scope),"Direct authenticated scope unavailable");
        let path=w.state.join("direct.db");
        let actual=Path::new(index.db.path().context("actual Direct SQLite connection missing path")?).canonicalize()?;
        ensure!(actual==path.canonicalize()?&&actual==path,"Direct original index connection path differs");
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        cloudsync_base::managed_local_security::locked_path_matches(&file,&path)?;
        let native_id=cloudsync_base::managed_local_security::full_file_identity_handle(&file)?;
        let epoch=index.epoch()?;
        let owner_subject=model::digest(&serde_json::to_vec(&("CS/direct-initial-layout/v1",
            model::ordinary_directory_full_identity(&w.root)?,model::ordinary_directory_full_identity(&w.state)?,authenticated_scope))?);
        let proof=Self{native_id,epoch,owner_subject};
        validate(&proof)?;
        w.verify()?;
        cloudsync_base::managed_local_security::locked_path_matches(&file,&path)?;
        Ok(proof)
    }
    fn digest(&self)->Result<String>{validate(self)?;Ok(model::digest(&serde_json::to_vec(self)?))}
}
fn schema(conn:&Connection)->Result<bool>{
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    let table:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='direct_initial_layout')",[],|r|r.get(0))?;
    ensure!(match version{Some(v)=>v==VERSION&&table,None=>!table},"unknown original Direct layout journal; retained");
    Ok(version.is_some())
}
fn row(conn:&Connection)->Result<Option<(NativeIndexProof,String,i64)>>{
    if !schema(conn)?{return Ok(None)}
    let (raw,digest,phase):(Vec<u8>,String,i64)=conn.query_row(
        "SELECT proof,digest,phase FROM direct_initial_layout WHERE id=1 AND length(proof)<=1024",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).context("original Direct layout evidence absent or oversized")?;
    let proof:NativeIndexProof=serde_json::from_slice(&raw)?;
    ensure!(matches!(phase,0..=2)&&proof.digest()?==digest&&serde_json::to_vec(&proof)?==raw,"original Direct layout evidence corrupt");
    Ok(Some((proof,digest,phase)))
}
/// Never fabricate a marker for an older/rebuilt ordinary index. Real fresh
/// registered enrollment plus exact native current index is prerequisite.
pub fn create_original(w:&Workspace,registered:&VerifiedProcessorFamily,config:&Config,proof:&NativeIndexProof)->Result<()>{
    ensure!(registered.was_fresh_enrollment(),"original layout marker requires genuine new owner");
    registered.verify_workspace(w,config)?;
    let mut conn=crate::workspace_policy_state::open_owned_workspace_state(w,false)?.context("actual Direct state unavailable")?;
    // This is create-only authority: hold the actual same-state transaction
    // while requiring marker absence, never idempotently adopt a prior row.
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    crate::external_config_edit::require_settled(&tx)?;
    ensure!(!schema(&tx)?,"prior original Direct layout evidence retained");
    tx.execute_batch("CREATE TABLE direct_initial_layout(id INTEGER PRIMARY KEY CHECK(id=1),proof BLOB NOT NULL CHECK(length(proof)<=1024),
        digest TEXT NOT NULL CHECK(length(digest)=64),phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2))")?;
    tx.execute("INSERT INTO direct_initial_layout VALUES(1,?1,?2,0)",params![serde_json::to_vec(proof)?,proof.digest()?])?;
    tx.execute("INSERT INTO schema_versions(module,version) VALUES(?1,?2)",params![MODULE,VERSION])?;
    tx.commit()?;
    ensure!(row(&conn)?.is_some_and(|(p,_,phase)|p==*proof&&phase==0),"original layout marker readback differs");
    w.verify()
}
/// If an index changed/rebuilt while the pristine marker survived, ordinary
/// dispatch must consume the old marker before any remote effect; it cannot
/// be used to authorize the new index.
#[derive(Debug)]
pub struct PendingPristine{
    digest:String,
    eligible:bool,
}
impl PendingPristine{
    pub fn require_eligible(&self)->Result<&str>{
        ensure!(self.eligible,"original Direct index/owner changed; prior layout requires qualification");
        Ok(&self.digest)
    }
}
pub fn inspect(w:&Workspace,current:impl FnOnce()->Result<NativeIndexProof>)->Result<Option<PendingPristine>>{
    let r=crate::workspace_policy_state::with_owned_state_scope(w,|dir,scope|{
        let(_,r)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|row(tx))?;
        Ok(r)
    })?;
    // Do not open/hash an additional native index/owner proof for an ordinary
    // existing workspace whose optional first-layout marker is already used.
    let Some((stored,digest,0))=r else{return Ok(None)};
    Ok(Some(PendingPristine{digest,eligible:stored==current()?}))
}
/// Registered runtime observation. Unlike a generic marker-only diagnostic,
/// phase 2 requires its independently settled positive external creation
/// receipt. Missing evidence cannot be interpreted as ordinary/no-layout.
/// One authority snapshot at workspace open, not per-file.
pub fn observe_registered(w:&Workspace,current:impl FnOnce()->Result<NativeIndexProof>)->Result<(Option<PendingPristine>,Option<crate::external_config_edit::InitialRoutePrepared>)>{
    let (row,receipt)=crate::workspace_policy_state::with_owned_state_scope(w,|dir,scope|{
        let (_,result)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            crate::external_config_edit::require_settled(tx)?;
            let r=row(tx)?;
            let receipt=match r.as_ref(){Some((_,digest,2))=>Some(crate::external_config_edit::read_initial_route_receipt(tx,digest)?),_=>None};
            Ok((r,receipt))
        })?;Ok(result)
    })?;
    let pending=match row{Some((stored,digest,0))=>Some(PendingPristine{digest,eligible:stored==current()?}),_=>None};
    Ok((pending,receipt))
}
pub fn require_no_promoted_route(w:&Workspace)->Result<()>{
    let promoted=crate::workspace_policy_state::with_owned_state_scope(w,|dir,scope|{
        let(_,r)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            crate::external_config_edit::require_settled(tx)?;Ok(row(tx)?.is_some_and(|(_,_,phase)|phase==2))
        })?;Ok(r)
    })?;
    ensure!(!promoted,"promoted Direct route cannot return to ordinary Raw layout; explicit layout conversion required");Ok(())
}
fn consume_in_tx(conn:&Connection,digest:&str,phase:i64)->Result<()>{
    ensure!(!conn.is_autocommit()&&matches!(phase,1|2),"original Direct layout consume requires actual transaction");
    let(_,current,actual)=row(conn)?.context("original Direct layout marker missing")?;
    ensure!(actual==0&&current==digest,"original Direct layout no longer pristine");
    ensure!(conn.execute("UPDATE direct_initial_layout SET phase=?1 WHERE id=1 AND phase=0 AND digest=?2",params![phase,digest])?==1,
        "original Direct layout consumption changed");
    Ok(())
}
/// Called once, before the first potentially mutating ordinary dispatch; no
/// ordinary remote write is allowed while this marker remains reusable.
pub fn consume_before_ordinary(w:&Workspace,mark:&PendingPristine)->Result<()>{
    w.require_exclusive_owner()?;w.verify()?;
    let mut conn=crate::workspace_policy_state::open_owned_workspace_state(w,false)?.context("actual Direct state unavailable")?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    crate::external_config_edit::require_settled(&tx)?;
    consume_in_tx(&tx,&mark.digest,1)?;
    tx.commit()?;w.verify()
}
/// Fresh Pack/Split reservation verifies this exact original marker, then the
/// final policy CAS consumes it in the same external metadata receipt txn.
pub(crate) fn verify_for_promotion(conn:&Connection,digest:&str)->Result<()>{
    ensure!(!conn.is_autocommit(),"original layout promotion requires actual transaction");
    let(_,current,phase)=row(conn)?.context("original Direct layout marker missing")?;
    ensure!(current==digest&&phase==0,"original Direct layout no longer pristine");
    Ok(())
}
pub(crate) fn consume_for_promotion(conn:&Connection,digest:&str)->Result<()>{consume_in_tx(conn,digest,2)}

#[cfg(test)]
mod diagnostic_owned_tests{
 use super::*;
 use cloudsync_base::processor_family::ProcessorFamily;
 use crate::{processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
 #[test]
 fn actual_owned_original_marker_native_identity_and_monotonic_consume()->Result<()>{
  for promote in [false,true]{
   let t=tempfile::tempdir()?;let parent=t.path().canonicalize()?;
   let root=parent.join("root");let state=parent.join("state");let remote=parent.join("remote");
   std::fs::create_dir(&root)?;std::fs::create_dir(&remote)?;
   let registry=Registry::owned_fixture(&t)?;
   let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":remote.to_string_lossy()}}))?;
   let route=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"layout-original",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
   let(w,verified)=route.open(&cfg)?;
   let index=Index::open(&w.state.join("direct.db"),&w.root)?;
   let scope=model::digest(b"synthetic qualified fixture scope");
   let proof=NativeIndexProof::observe(&w,&index,&scope)?;
   assert!(inspect(&w,||panic!("absent marker must not observe index"))?.is_none());
   create_original(&w,&verified,&cfg,&proof)?;
   assert!(create_original(&w,&verified,&cfg,&proof).is_err());
   let mut foreign=proof.clone();foreign.owner_subject=model::digest(b"foreign synthetic scope");
   assert!(inspect(&w,||Ok(foreign.clone()))?.unwrap().require_eligible().is_err());
   let mut foreign=proof.clone();foreign.native_id=format!("{}:{}", "0".repeat(16),"0".repeat(32));
   assert!(inspect(&w,||Ok(foreign.clone()))?.unwrap().require_eligible().is_err());
   let mark=inspect(&w,||NativeIndexProof::observe(&w,&index,&scope))?.unwrap();
   let digest=mark.require_eligible()?.to_string();
   if promote{
    let mut c=crate::workspace_policy_state::open_owned_workspace_state(&w,false)?.unwrap();
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    assert!(verify_for_promotion(&tx,&model::digest(b"wrong receipt")).is_err());
    verify_for_promotion(&tx,&digest)?;
    consume_for_promotion(&tx,&digest)?;
    assert!(verify_for_promotion(&tx,&digest).is_err());
    tx.commit()?;
   }else{
    consume_before_ordinary(&w,&mark)?;
    assert!(consume_before_ordinary(&w,&mark).is_err());
   }
   assert!(inspect(&w,||panic!("consumed marker must not reobserve index"))?.is_none());
   drop(index);drop(verified);drop(w);
   let route=RegisteredWorkspaceRoute::preflight_in(registry,"layout-original",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,false)?;
   let(w,verified)=route.open(&cfg)?;
   let index=Index::open(&w.state.join("direct.db"),&w.root)?;
   let proof=NativeIndexProof::observe(&w,&index,&scope)?;
   assert!(!verified.was_fresh_enrollment());
   assert!(create_original(&w,&verified,&cfg,&proof).is_err());
   assert!(inspect(&w,||panic!("reopened consumed marker must not reobserve"))?.is_none());
   println!("OUT09A_MARKER_WITNESS phase={} actual_native_id={} actual_epoch={} no_auto_reenroll=true",if promote{2}else{1},proof.native_id,proof.epoch);
  }
  Ok(())
 }
}
