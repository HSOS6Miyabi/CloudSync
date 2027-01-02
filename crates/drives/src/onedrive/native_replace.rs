//! OneDrive adapter for the common native same-stage replacement journal.
//! Provider transport checks stored bytes/version; the base owns native file,
//! ACL, durable intent, old archive and final publication proofs.
//! Activation requires the caller to bridge the returned phase-7 receipt into
//! its durable cursor/baseline and to qualify scanner transaction names.
use super::{Drive,Item,local::{Local,Entry},state::{State,DurableNativeProjection}};
use anyhow::{ensure,Context,Result};
use cloudsync_base::{model, native_replacement::{NativeReplacementReservation,NativeReplacementIntent,
    NativeReplacementReceipt,NativeDownloadProjectionHold},
    native_replacement_journal::{ReplacementJournal,Phase},
    owned_workspace_state::open_owned_workspace_state,
    storage_transforms::{LogicalDownloadWriter,WorkspaceTransforms},
    transfer::FileProgress};
use serde_json::{Value,json};
use std::io::{self,Write};

/// OD's historic padded key and the native stable-source key are the SAME
/// numeric volume/file components. Convert only a valid ordinary native key;
/// never normalize a synthetic link projection into a file authority.
fn legacy_key(padded:&str)->Result<String>{
    let(v,i)=padded.split_once(':').context("OneDrive native key is not a file identity")?;
    ensure!(v.len()==8&&i.len()==16,"OneDrive native file key width differs");
    let v=u32::from_str_radix(v,16)?;let i=u64::from_str_radix(i,16)?;
    ensure!(v!=0&&i!=0&&padded==format!("{v:08x}:{i:016x}"),"OneDrive native file key not canonical");
    Ok(format!("{v:x}:{i:x}"))
}
fn padded_key(legacy:&str)->Result<String>{
    let(v,i)=legacy.split_once(':').context("native download receipt has no ordinary key")?;
    let v=u32::from_str_radix(v,16)?;let i=u64::from_str_radix(i,16)?;
    ensure!(v!=0&&i!=0&&legacy==format!("{v:x}:{i:x}"),"native download receipt key not canonical");
    Ok(format!("{v:08x}:{i:016x}"))
}
fn remote_basis(drive:&Drive,item:&Item)->Value{
    json!({"driver":"onedrive","drive_id":drive.drive_id,"root_id":drive.root_id,"item":item})
}
// Preserve the exact previously paired remote revision and baseline in the
// same durable reservation. A new remote item alone does not prove what the
// old cursor meant when a crash leaves publication ahead of projection.
// When explicit KeepRemote replaces a locally edited file, record the exact
// displaced on-disk local entry alongside the persisted prior_baseline.
fn bound_basis(drive:&Drive,item:&Item,prior:&Item,old:&Entry,displaced_local:Option<&Entry>)->Value{
    let mut basis=remote_basis(drive,item);
    basis["prior_item"]=json!(prior);
    basis["prior_baseline"]=json!(old);
    if let Some(local)=displaced_local{
        basis["displaced_local"]=json!(local);
    }
    basis
}
fn matches_remote(drive:&Drive,item:&Item,basis:&Value)->bool{
    let mut bare=basis.clone();
    if let Some(obj)=bare.as_object_mut(){obj.remove("prior_item");obj.remove("prior_baseline");obj.remove("displaced_local");}
    remote_basis(drive,item)==bare
}
pub(super) fn exact_entry(a:&Entry,b:&Entry)->bool{
    a==b&&a.stored_codec==b.stored_codec&&a.stored_size==b.stored_size
}
// Different Graph IDs at one logical slot are a real deletion+creation,
// never an inferred rename. The old exact prior must be absent by ID;
// Drive::get returns None only on HTTP 404 (403/unknown fail closed).
fn paired_leaf(prior:&Item,item:&Item)->bool{
    !prior.folder&&!item.folder&&prior.parent_id==item.parent_id&&prior.name==item.name
        &&!prior.id.is_empty()&&!item.id.is_empty()&&!prior.etag.is_empty()&&!item.etag.is_empty()
}
fn verify_displaced_prior(drive:&Drive,prior:&Item,item:&Item)->Result<()>{
    ensure!(paired_leaf(prior,item),"OneDrive native replacement paired leaf differs");
    if prior.id!=item.id{
        ensure!(drive.get(&prior.id)?.is_none(),"OneDrive prior item still exists; same-name replacement held");
    }
    Ok(())
}
fn projected_entry(physical:&model::Entry,codec:&str,stored_bytes:u64)->Result<Entry>{
    ensure!(physical.kind=="file"&&physical.valid(),"OneDrive native projection entry invalid");
    Ok(Entry{local_id:padded_key(&physical.file_key)?,folder:false,hash:physical.hash.clone(),size:physical.size,
        stored_codec:(codec!="plain").then(||codec.to_owned()),stored_size:(codec!="plain").then_some(stored_bytes)})
}
struct LogicalSink<W>{inner:W,b3:blake3::Hasher,bytes:u64}
impl<W:Write> Write for LogicalSink<W>{
    fn write(&mut self,data:&[u8])->io::Result<usize>{
        let n=self.inner.write(data)?;
        if n>data.len(){return Err(io::Error::other("native download sink extent invalid"));}
        self.bytes=self.bytes.checked_add(n as u64).ok_or_else(||io::Error::other("native download logical extent overflow"))?;
        self.b3.update(&data[..n]);Ok(n)
    }
    fn flush(&mut self)->io::Result<()>{self.inner.flush()}
}
pub(super) struct PendingDownload{
    scope:String,op:String,target:String,basis:Value,entry:Entry,
}
impl PendingDownload{
    /// Call immediately before the actual baseline transaction, not during
    /// the rest of the sync pass or network work. Positive remote version
    /// is re-observed, and both native objects remain held through commit.
    pub(super) fn hold(&self,state:&State,drive:&Drive)->Result<NativeDownloadProjectionHold>{
        self.verify_remote(state,drive)?;
        self.hold_verified(state,drive)
    }
    fn verify_remote(&self,state:&State,drive:&Drive)->Result<()>{
        ensure!(state.native_replacement_scope(drive)?==self.scope,"OneDrive native projection owner changed");
        let item:Item=serde_json::from_value(self.basis["item"].clone())?;
        ensure!(matches_remote(drive,&item,&self.basis),"OneDrive native remote basis differs");
        let prior:Item=serde_json::from_value(self.basis["prior_item"].clone())?;
        verify_displaced_prior(drive,&prior,&item)?;
        drive.check_download_version(&item).map(|_|())
    }
    fn hold_verified(&self,state:&State,drive:&Drive)->Result<NativeDownloadProjectionHold>{
        ensure!(state.native_replacement_scope(drive)?==self.scope,"OneDrive native projection owner changed");
        let conn=open_owned_workspace_state(&state.workspace,false)?.context("native download state missing")?;
        let journal=ReplacementJournal::open_existing_module(conn,&self.scope)?.context("native download journal missing")?;
        let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&self.op,&self.target)?;
        ensure!(record.phase==Phase::Committed,"OneDrive native download phase not committed");
        let receipt=record.receipt.context("OneDrive native receipt missing")?;
        let owner=||state.workspace.require_exclusive_owner();
        let held=record.intent.hold_download_projection(&receipt,&state.workspace,&self.basis,&owner)?;
        ensure!(exact_entry(&projected_entry(held.current(),held.metadata().codec(),held.metadata().stored_bytes())?,&self.entry),
            "OneDrive native download pending row differs");
        Ok(held)
    }
    /// The caller supplies the actual post-commit persisted baseline row and
    /// exact remote item from that same durable snapshot, while hold is live.
    /// No success is inferred from an in-memory row or a file pathname.
    pub(super) fn projected(&self,state:&State,drive:&Drive,readback:&DurableNativeProjection,
        held:&NativeDownloadProjectionHold)->Result<()>{
        let (committed,item)=readback.row(&self.scope,&self.target)?;
        let prior:Item=serde_json::from_value(self.basis["prior_item"].clone())?;
        if prior.id!=item.id{
            ensure!(!readback.contains_remote_id(&prior.id),"OneDrive durable displaced item still present");
        }
        ensure!(state.native_replacement_scope(drive)?==self.scope&&matches_remote(drive,item,&self.basis)
            &&committed==&self.entry&&committed.stored_codec==self.entry.stored_codec
            &&committed.stored_size==self.entry.stored_size
            &&exact_entry(&projected_entry(held.current(),held.metadata().codec(),held.metadata().stored_bytes())?,&self.entry),
            "OneDrive durable baseline projection differs");
        let conn=open_owned_workspace_state(&state.workspace,false)?.context("native download state missing")?;
        let mut journal=ReplacementJournal::open_existing_module(conn,&self.scope)?.context("native download journal missing")?;
        let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&self.op,&self.target)?;
        ensure!(record.phase==Phase::Committed,"OneDrive native download phase changed");
        let receipt=record.receipt.context("OneDrive native receipt missing")?;
        let digest=model::digest(&serde_json::to_vec(&(&self.scope,&self.op,&self.target,&self.basis,committed))?);
        journal.projected(&self.op,&receipt,&digest)
    }
}
/// Positive evidence that the known deferred error occurred *before*
/// reserve_name, CreateNew or any publication. Late Busy/unknown cannot be
/// isolated through this marker.
#[derive(Debug)]
struct UnpublishedAdmissionDeferred(anyhow::Error);
impl std::fmt::Display for UnpublishedAdmissionDeferred{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        write!(f,"OneDrive existing target admission deferred: {}",self.0)
    }
}
impl std::error::Error for UnpublishedAdmissionDeferred{
    fn source(&self)->Option<&(dyn std::error::Error+'static)>{Some(self.0.as_ref())}
}
pub(super) fn known_unpublished_admission(error:&anyhow::Error)->bool{
    error.downcast_ref::<UnpublishedAdmissionDeferred>().is_some()
}
pub(super) fn receive_existing(state:&State,disk:&Local,drive:&Drive,path:&str,old:&Entry,disk_old:&Entry,item:&Item,prior:&Item,
    transforms:Option<&WorkspaceTransforms>,recorded_codec:Option<&str>,progress:&mut FileProgress)
    ->Result<(Entry,Option<PendingDownload>)>{
    let w=&state.workspace;w.require_exclusive_owner()?;
    ensure!(disk.root_path()==w.root.as_path()&&!old.folder&&!disk_old.folder&&!item.folder,"OneDrive ordinary replacement scope differs");
    let scope=state.native_replacement_scope(drive)?;
    ensure!(paired_leaf(prior,item),"OneDrive native replacement requires the same paired remote leaf");
    let displaced_local=(disk_old!=old).then_some(disk_old);
    let basis=bound_basis(drive,item,prior,old,displaced_local);
    let old_key=legacy_key(&disk_old.local_id)?;
    let old_model=model::Entry{kind:"file".into(),file_key:old_key.clone(),hash:disk_old.hash.clone(),size:disk_old.size,..Default::default()};
    let op=model::digest(&serde_json::to_vec(&(&scope,path,&basis,model::new_id()))?);
    let owner=||w.require_exclusive_owner();
    let reservation=NativeReplacementReservation::capture(&w.root,&w.work,&scope,&op,path,&model::new_id(),&old_model,basis.clone(),&owner)
        .map_err(|error|if cloudsync_base::upload_source::is_deferred(error.as_ref()){
            anyhow::Error::from(UnpublishedAdmissionDeferred(error))
        }else{error})?;
    // No stage or durable intent if remote absence is unproved.
    verify_displaced_prior(drive,prior,item)?;
    let conn=open_owned_workspace_state(w,true)?.context("OneDrive native state missing")?;
    let mut journal=ReplacementJournal::open(conn,&scope)?;
    ensure!(!journal.operation_present(&op,path)?,"OneDrive native download already has durable evidence; reconcile first");
    reservation.reserve_name(&mut journal)?;
    let (file,bound,_stage)=reservation.create_candidate(&mut journal,&owner)?;
    let id=cloudsync_base::managed_local_security::full_file_identity_handle(&file)?;
    let acl=cloudsync_base::managed_local_security::acl_fingerprint_handle(&file)?;
    let received=(||->Result<(u64,String,&'static str)>{
        let mut sink=LogicalSink{inner:file.writer(),b3:blake3::Hasher::new(),bytes:0};
        let local_path=w.path(path)?;
        let mut decoder=LogicalDownloadWriter::new(transforms,recorded_codec,Some(&local_path),path,item.size,&mut sink)?;
        {let mut wire=progress.writer(&mut decoder);drive.download(item,0,item.size,&mut wire)?;}
        let codec=decoder.finish()?;
        // Different-ID old absence must still be true after the actual
        // checked new-version stream, before candidate seal/publication.
        verify_displaced_prior(drive,prior,item)?;
        let LogicalSink{inner,b3,bytes}=sink;drop(inner);
        if let Some(mtime)=(item.modified!=0).then(||super::unix_to_system_time(item.modified)).flatten(){file.set_modified(mtime)?;}
        cloudsync_transfer_io::file::sync(&file)?;
        Ok((bytes,b3.finalize().to_hex().to_string(),codec))
    })();
    let (len,b3,codec)=match received{
        Ok(v)=>v,
        Err(error)=>{
            // Only a known unsealed candidate may be disposed. Exact native
            // reopen and durable -1 reservation proof; unknown retains bytes.
            drop(file);
            reservation.discard_bound_unpublished(&mut journal,&id,&acl,&owner)
                .context("OneDrive failed download candidate discard unproved; retain")?;
            return Err(error)
        }
    };
    if len==disk_old.size&&b3==disk_old.hash{
        reservation.prove_bound_old_retention(&journal,&bound,disk_old.size,&disk_old.hash,&old_key,&owner)?;
        disk.verify_file(path,disk_old)?;
        drop(file);reservation.discard_bound_unpublished(&mut journal,&id,&acl,&owner)?;
        let mut entry=disk_old.clone();entry.stored_codec=(codec!="plain").then(||codec.to_owned());
        entry.stored_size=(codec!="plain").then_some(item.size);
        return Ok((entry,None));
    }
    let intent=reservation.seal_download_candidate(&mut journal,&bound,&file,&b3,len,item.size,codec,&owner)?;
    drop(file);
    let receipt=intent.recover(&mut journal,&owner,&mut |_|Ok(()))?;
    let entry=projected_entry(&intent.download_receipt_entry(&receipt,&basis)?,codec,item.size)?;
    let pending=PendingDownload{scope,op,target:path.to_owned(),basis,entry:entry.clone()};
    Ok((entry,Some(pending)))
}

/// Reconcile one already-published native receipt. The old delta cursor is
/// deliberately retained: this transaction projects only its paired leaf,
/// never consumes unrelated changes from a newer remote delta.
pub(super) fn recover_published(state:&mut State,drive:&Drive,scope:&str,op:&str,target:&str)->Result<()>{
    use cloudsync_base::native_replacement::NativeBoundCandidate;
    ensure!(state.native_replacement_scope(drive)?==scope,"native recovery owner differs");
    let conn=open_owned_workspace_state(&state.workspace,false)?.context("native recovery authority missing")?;
    let journal=ReplacementJournal::open_existing_module(conn,scope)?.context("native recovery journal missing")?;
    let (reservation,_bound,phase)=journal.inspect_candidate::<NativeReplacementReservation<Value>,NativeBoundCandidate>(op,target)?;
    ensure!(phase==Phase::Committed as i64,"native replacement incomplete; retain all evidence");
    let basis=reservation.remote_basis().clone();
    let item:Item=serde_json::from_value(basis["item"].clone())?;
    let prior:Item=serde_json::from_value(basis["prior_item"].clone())?;
    let old:Entry=serde_json::from_value(basis["prior_baseline"].clone())?;
    let displaced_local:Option<Entry>=basis.get("displaced_local").cloned().map(serde_json::from_value).transpose()?;
    ensure!(bound_basis(drive,&item,&prior,&old,displaced_local.as_ref())==basis&&!item.folder&&!prior.folder&&!old.folder
        &&displaced_local.as_ref().is_none_or(|d|!d.folder&&d!=&old)
        &&paired_leaf(&prior,&item),
        "native recovery paired prior missing or differs");
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,target)?;
    let receipt=record.receipt.context("native recovery receipt missing")?;
    let (metadata,_,_)=record.intent.download_projection_for_remote(&basis)?;
    let entry=projected_entry(&record.intent.download_receipt_entry(&receipt,&basis)?,metadata.codec(),metadata.stored_bytes())?;
    drop(journal);
    let pending=PendingDownload{scope:scope.into(),op:op.into(),target:target.into(),basis,entry};
    let held=pending.hold(state,drive)?;
    let expected_prev=displaced_local.as_ref().unwrap_or(&old);
    ensure!(padded_key(&held.previous().file_key)?==expected_prev.local_id&&held.previous().hash==expected_prev.hash
        &&held.previous().size==expected_prev.size,"native recovery old sealed baseline differs");
    let mut snapshot=state.snapshot.clone().context("native recovery has no prior snapshot")?;
    ensure!(!snapshot.resync_upload&&!snapshot.retained_remote_missing.contains(target),
        "native recovery cannot infer a retained/resync predecessor");
    let paths=snapshot.paths(&drive.root_id)?;
    let indexed=paths.get(target).context("native recovery path no longer indexed")?;
    let prior_value=json!(&prior);let new_value=json!(&item);
    let old_baseline=state.baseline.get(target).context("native recovery baseline missing")?;
    if exact_entry(old_baseline,&pending.entry)&&json!(indexed)==new_value
        &&!snapshot.review_base.contains_key(target){
        // Crash after the SQLite transaction, before acknowledging phase 8.
        ensure!(prior.id==item.id||!snapshot.items.contains_key(&prior.id),
            "native recovery displaced item remains in projected snapshot");
    }else{
        ensure!(exact_entry(old_baseline,&old),"native recovery baseline has another generation");
        let paired=snapshot.review_base.get(target).unwrap_or(indexed);
        ensure!(json!(paired)==prior_value&&(json!(indexed)==prior_value||json!(indexed)==new_value),
            "native recovery paired remote revision changed");
        if prior.id!=item.id{
            if json!(indexed)==prior_value{
                ensure!(!snapshot.items.contains_key(&item.id)&&
                    snapshot.items.get(&prior.id).is_some_and(|v|json!(v)==prior_value),
                    "native recovery displaced item aliases another indexed path");
                snapshot.items.remove(&prior.id);
                if let Some(alias)=snapshot.logical_names.remove(&prior.id){
                    ensure!(snapshot.logical_names.insert(item.id.clone(),alias).is_none(),
                        "native recovery logical alias collision");
                }
            }else{
                ensure!(!snapshot.items.contains_key(&prior.id),
                    "native recovery displaced item still exists at another indexed path");
            }
        }
        snapshot.items.insert(item.id.clone(),item.clone());
        snapshot.review_base.remove(target);
        ensure!(snapshot.paths(&drive.root_id)?.get(target).is_some_and(|v|json!(v)==new_value),
            "native recovery changed logical name or parent");
        let mut baseline=state.baseline.clone();
        baseline.insert(target.into(),pending.entry.clone());
        state.commit(snapshot,baseline)?;
    }
    let readback=state.native_projection_readback(drive)?;
    pending.projected(state,drive,&readback,&held)
}

#[derive(Default)]
pub(super) struct RecoveryHolds{
    pub(super) paths:std::collections::BTreeSet<String>,
    pub(super) local_keys:std::collections::BTreeSet<String>,
    pub(super) remote_ids:std::collections::BTreeSet<String>,
}
/// Existing-only bounded journal census. A malformed ownership scope aborts
/// the pass; an ordinary pending operation holds only its target and aliases.
pub(super) fn recover_before_scan(state:&mut State,drive:&Drive,scope:&str)->Result<RecoveryHolds>{
    use cloudsync_base::native_replacement::NativeBoundCandidate;
    let mut holds=RecoveryHolds::default();
    let Some(conn)=open_owned_workspace_state(&state.workspace,false)? else{return Ok(holds)};
    let Some(journal)=ReplacementJournal::open_existing_module(conn,scope)? else{return Ok(holds)};
    let mut after=String::new();
    loop{
        let page=journal.active_target_page(&after)?;
        if page.is_empty(){break}
        for (op,target) in page{
            after=op.clone();
            ensure!(model::valid_path(&target),"native replacement target invalid");
            let (reservation,bound,phase)=journal.inspect_candidate::<NativeReplacementReservation<Value>,NativeBoundCandidate>(&op,&target)?;
            let basis=reservation.remote_basis();
            let item:Item=serde_json::from_value(basis["item"].clone())?;
            let prior:Item=serde_json::from_value(basis["prior_item"].clone())?;
            let old:Entry=serde_json::from_value(basis["prior_baseline"].clone())?;
            let displaced_local:Option<Entry>=basis.get("displaced_local").cloned().map(serde_json::from_value).transpose()?;
            ensure!(bound_basis(drive,&item,&prior,&old,displaced_local.as_ref())==*basis&&!old.folder&&!item.folder
                &&displaced_local.as_ref().is_none_or(|d|!d.folder&&d!=&old),
                "native replacement pending owner/basis unknown");
            if phase==Phase::Committed as i64{
                if recover_published(state,drive,scope,&op,&target).is_ok(){continue}
                // Include the published native key even when the remote item
                // changed; an alias must not become an independent upload.
                let row=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,&target)?;
                let receipt=row.receipt.context("native pending receipt missing")?;
                let current=row.intent.download_receipt_entry(&receipt,basis)?;
                holds.local_keys.insert(padded_key(&current.file_key)?);
            }
            holds.paths.insert(target);
            if let Some(bound)=bound{
                let key=bound.scan_key().context("native pending candidate alias witness unavailable")?;
                legacy_key(key)?; // canonical padded key from actual native held file
                holds.local_keys.insert(key.to_owned());
            }
            holds.local_keys.insert(old.local_id);
            if let Some(displaced)=displaced_local{holds.local_keys.insert(displaced.local_id);}
            holds.remote_ids.insert(prior.id);
            holds.remote_ids.insert(item.id);
        }
    }
    Ok(holds)
}

/// Settle the common state.db receipts only after the *same* actual index and
/// cursor transaction. On error leave phase 7 for pre-scan recovery.
pub(super) fn commit_downloads(state:&mut State,drive:&Drive,snapshot:super::delta::Snapshot,
    next:std::collections::BTreeMap<String,Entry>,pending:&[PendingDownload])->Result<()>{
    if pending.is_empty(){return state.commit(snapshot,next)}
    let mut held=Vec::with_capacity(pending.len());
    for receipt in pending{receipt.verify_remote(state,drive)?;}
    for receipt in pending{held.push(receipt.hold_verified(state,drive)?);}
    state.commit(snapshot,next)?;
    let readback=state.native_projection_readback(drive)?;
    for (receipt,proof) in pending.iter().zip(&held){receipt.projected(state,drive,&readback,proof)?;}
    Ok(())
}
