//! Thin Drive adapter for the shared native replacement receipt. Network
//! verification remains in the existing Drive download and child-list paths.
use super::{http::Client,index::Index,media,parse_rfc3339,Item,Record,Scope};
use anyhow::{ensure,Context,Result};
use cloudsync_base::{
    model::{self,Entry,Workspace},
    native_replacement::{NativeBoundCandidate,NativeReplacementIntent,NativeReplacementReceipt,NativeReplacementReservation},
    native_replacement_journal::{Phase,ReplacementJournal},
    owned_workspace_state::open_owned_workspace_state,
    storage_transforms::WorkspaceTransforms,
    transfer::FileProgress,
};
use serde_json::{json,Value};
use cloudsync_base::upload_source::UploadSourceError;
/// Only a positively classified file-local sharing violation may become a
/// pending native HOLD; unknown identity, malformed authority or generic
/// IO is never inferred recoverable from an error string.
fn file_busy(e:&anyhow::Error)->bool{
    matches!(e.downcast_ref::<UploadSourceError>(),Some(UploadSourceError::Busy))
}
fn stale_selected(e:&anyhow::Error)->bool{
    e.is::<super::sync::SelectedChildVersionChanged>()
}

fn basis(scope:&Scope,item:&Item,prior:Option<&str>,old:&Entry)->Value{
    json!({"driver":"google-drive","scope":scope,"item":item,"prior":prior,"old":old})
}
fn decode_basis(scope:&Scope,remote:&Value)->Result<(Item,Option<String>,Entry)>{
    let item:Item=serde_json::from_value(remote["item"].clone())?;
    let prior:Option<String>=serde_json::from_value(remote["prior"].clone())?;
    let old:Entry=serde_json::from_value(remote["old"].clone())?;
    ensure!(old.kind=="file"&&old.valid()&&!old.file_key.is_empty()
        &&basis(scope,&item,prior.as_deref(),&old)==*remote,"Drive native exact remote basis differs");
    super::listing::validate_metadata(&item)?;
    Ok((item,prior,old))
}

pub(super) struct PendingDownload{
    pub(super) op:String,
    pub(super) target:String,
    basis:Value,
    scope:String,
}
impl PendingDownload{
    /// Existing native phase7 is authoritative until exact persisted baseline
    /// projection and the final old/new native proofs are both verified.
    pub(super) fn project(self,w:&Workspace,index:&Index,scope:&Scope,item:&Item,
        verify_remote:&impl Fn()->Result<()>)->Result<Entry>{
        self.project_inner(w,index,scope,item,verify_remote,false)?.context("Drive native projection unexpectedly held")
    }
    fn project_inner(self,w:&Workspace,index:&Index,scope:&Scope,item:&Item,
        verify_remote:&impl Fn()->Result<()>,startup_recovery:bool)->Result<Option<Entry>>{
        ensure!(index.native_replacement_scope(w)?==self.scope,"Drive native projection owner differs");
        let(saved,prior,_)=decode_basis(scope,&self.basis)?;
        ensure!(saved.same(item),"Drive native projection remote basis differs");
        if let Err(e)=verify_remote(){
            if startup_recovery&&stale_selected(&e){return Ok(None);}
            return Err(e)
        }
        let conn=open_owned_workspace_state(w,false)?.context("Drive native state unavailable")?;
        let mut journal=ReplacementJournal::open_existing_module(conn,&self.scope)?.context("Drive native journal missing")?;
        let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&self.op,&self.target)?;
        ensure!(record.phase==Phase::Committed,"Drive native download not committed");
        let receipt=record.receipt.context("Drive native receipt missing")?;
        let owner=||w.require_exclusive_owner();
        let held=match record.intent.hold_download_projection(&receipt,w,&self.basis,&owner){
            Ok(held)=>held,
            Err(e) if startup_recovery&&file_busy(&e)=>return Ok(None),
            Err(e)=>return Err(e),
        };
        let expected_size:u64=item.size.as_deref().context("Drive remote stored size missing")?.parse()?;
        ensure!(held.metadata().stored_bytes()==expected_size,"Drive native remote stored extent differs");
        let local=held.current().clone();
        let stored_codec=(held.metadata().codec()!="plain").then(||held.metadata().codec().to_owned());
        let row=Record{local:local.clone(),remote:item.clone(),stored_codec};
        let digest=index.commit_native_projection(&self.target,prior.as_deref(),&row)?;
        journal.projected(&self.op,&receipt,&digest)?;
        Ok(Some(local))
    }
}

pub(super) enum Received{
    // Exact existing logical bytes: dispose only the positively unsealed
    // private candidate. Ordinary caller performs its normal baseline put.
    Unchanged(Entry),
    // Native phase7 already owns old archive and visible new generation.
    Pending(PendingDownload),
}

/// No caller-owned ordinary source is locked across network. The sole
/// private candidate is created and bound through the common journal before
/// GET, then filled by the same shared bounded decoder as fresh downloads.
pub(super) fn receive_existing(
    client:&Client,w:&Workspace,scope:&Scope,scope_binding:&str,
    path:&str,old:&Entry,item:&Item,prior:Option<&str>,
    transforms:Option<&WorkspaceTransforms>,recorded_codec:Option<&str>,
    verify_remote:&impl Fn()->Result<()>,
)->Result<(Received,Entry,Option<String>,FileProgress)>{
    w.require_exclusive_owner()?;
    ensure!(old.kind=="file"&&!old.file_key.is_empty()&&!item.folder(),"Drive native replacement requires ordinary files");
    verify_remote()?;
    let prepared=media::prepare_download(client,item)?;
    let stored_bytes=prepared.stored_bytes();
    let remote=basis(scope,item,prior,old);
    let op=format!("{}{}",model::new_id(),model::new_id());
    let conn=open_owned_workspace_state(w,true)?.context("Drive native state unavailable")?;
    ReplacementJournal::require_path_clear_existing(&conn,scope_binding,path)?;
    let mut journal=ReplacementJournal::open(conn,scope_binding)?;
    let owner=||w.require_exclusive_owner();
    let reservation=NativeReplacementReservation::capture(&w.root,&w.work,scope_binding,&op,path,&model::new_id(),old,remote.clone(),&owner)?;
    reservation.reserve_name(&mut journal)?;
    let(file,bound,_stage)=reservation.create_candidate(&mut journal,&owner)?;
    let id=cloudsync_base::managed_local_security::full_file_identity_handle(&file)?;
    let acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&file)?;
    let result=(||->Result<_>{
        let(mut entry,codec,progress)={
            let mut out=file.writer();
            media::download_into(client,w,item,prepared,path,path,old,transforms,recorded_codec,&mut out)?
        };
        if let Some(modified)=item.modified_time.as_deref().and_then(parse_rfc3339){
            file.set_modified(modified)?;
        }
        cloudsync_transfer_io::file::sync(&file)?;
        entry.modified=file.metadata()?.modified()?.duration_since(std::time::UNIX_EPOCH).ok()
            .map(|d|d.as_nanos().min(u64::MAX as u128)as u64).unwrap_or_default();
        verify_remote()?;
        Ok((entry,codec,progress))
    })();
    let(entry,codec,progress)=match result{
        Ok(value)=>value,
        Err(error)=>{
            drop(file);
            reservation.discard_bound_unpublished(&mut journal,&id,&acl,&owner)
                .context("Drive failed receive native candidate retained; discard not proved")?;
            return Err(error)
        }
    };
    let stored_codec=(codec!="plain").then(||codec.to_owned());
    if entry.size==old.size&&entry.hash==old.hash{
        reservation.prove_bound_old_retention(&journal,&bound,old.size,&old.hash,&old.file_key,&owner)?;
        ensure!(w.inspect(path,None,true)?==*old,"Drive same-content original changed");
        drop(file);
        reservation.discard_bound_unpublished(&mut journal,&id,&acl,&owner)?;
        return Ok((Received::Unchanged(old.clone()),old.clone(),stored_codec,progress));
    }
    let intent=reservation.seal_download_candidate(&mut journal,&bound,&file,&entry.hash,entry.size,stored_bytes,codec,&owner)?;
    drop(file);
    let receipt=intent.recover(&mut journal,&owner,&mut |_|Ok(()))?;
    let physical=intent.download_receipt_entry(&receipt,&remote)?;
    ensure!(physical.hash==entry.hash&&physical.size==entry.size,"Drive native receipt logical extent differs");
    let pending=PendingDownload{scope:scope_binding.into(),op,target:path.into(),basis:remote};
    Ok((Received::Pending(pending),physical,stored_codec,progress))
}

/// Read exact active durable evidence, never re-download an unknown receipt.
/// Pre-seal phases remain HOLD; callers must exclude only qualified owned
/// candidate names and avoid mutating overlapping target topology.
pub(super) fn recover_one(w:&Workspace,index:&Index,scope:&Scope,op:&str,target:&str,
    verify_remote:&impl Fn(&str,&Item)->Result<()>)->Result<Option<Entry>>{
    let scope_binding=index.native_replacement_scope(w)?;
    let conn=open_owned_workspace_state(w,false)?.context("Drive native state unavailable")?;
    let mut journal=ReplacementJournal::open_existing_module(conn,&scope_binding)?.context("Drive native journal missing")?;
    let(reservation,_,phase)=journal.inspect_candidate::<NativeReplacementReservation<Value>,NativeBoundCandidate>(op,target)?;
    let remote=reservation.remote_basis().clone();
    let(item,prior,_)=decode_basis(scope,&remote)?;
    if phase<0{return Ok(None);}
    if phase<Phase::Committed as i64{
        ensure!(index.native_prior_raw(target)?.as_deref()==prior.as_deref(),
            "Drive recovered native old baseline differs; retain");
    }
    if let Err(e)=verify_remote(target,&item){
        if stale_selected(&e){return Ok(None);}
        return Err(e)
    }
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,target)?;
    let owner=||w.require_exclusive_owner();
    if record.phase!=Phase::Committed{
        if let Err(e)=record.intent.recover(&mut journal,&owner,&mut |_|Ok(())){
            if file_busy(&e){return Ok(None);}
            return Err(e)
        }
    }
    drop(journal);
    let pending=PendingDownload{scope:scope_binding,op:op.into(),target:target.into(),basis:remote};
    pending.project_inner(w,index,scope,&item,&||verify_remote(target,&item),true)
}

/// Actual scoped pending census; aliases are metadata retained in the exact
/// original durable reservation, never inferred from arbitrary stage names.
pub(super) struct ActiveDownload{
    pub(super) op:String,pub(super) target:String,pub(super) item:Item,
    pub(super) old_key:String,pub(super) candidate_key:Option<String>,pub(super) phase:i64,
}
fn candidate_scan_key(padded:&str)->Result<String>{
    let(v,i)=padded.split_once(':').context("Drive bound candidate scan key missing")?;
    ensure!(v.len()==8&&i.len()==16,"Drive bound candidate key width differs");
    let v=u32::from_str_radix(v,16)?;let i=u64::from_str_radix(i,16)?;
    ensure!(v!=0&&i!=0&&padded==format!("{v:08x}:{i:016x}"),"Drive bound candidate key is not canonical");
    Ok(format!("{v:x}:{i:x}"))
}
pub(super) fn active_downloads(w:&Workspace,scope:&Scope,scope_binding:&str)->Result<Vec<ActiveDownload>>{
    let Some(conn)=open_owned_workspace_state(w,false)? else{return Ok(Vec::new())};
    let Some(journal)=ReplacementJournal::open_existing_module(conn,scope_binding)? else{return Ok(Vec::new())};
    let mut output=Vec::new();let mut after=String::new();
    loop{
        let page=journal.active_target_page(&after)?;
        if page.is_empty(){break;}
        for(op,target)in page{
            let(reservation,bound,phase)=journal.inspect_candidate::<NativeReplacementReservation<Value>,NativeBoundCandidate>(&op,&target)?;
            let(item,_,old)=decode_basis(scope,reservation.remote_basis())?;
            // GD activation requires the common bound scan-key extension.
            // A missing key in a bound GD row is unknown authority, not an
            // invitation to upload any potentially moved candidate alias.
            let candidate_key=bound.as_ref().map(|b|candidate_scan_key(
                b.scan_key().context("Drive previous bound candidate scan identity unavailable; retain")?)).transpose()?;
            after=op.clone();
            output.push(ActiveDownload{op,target,item,old_key:old.file_key,candidate_key,phase});
        }
    }
    Ok(output)
}
