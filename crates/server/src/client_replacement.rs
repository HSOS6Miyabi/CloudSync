//! Pinned CF conflict adapter for an already completed ordinary receiving inode.
//! The shared actor moves the original and the receiving inode; it never
//! creates a second payload. Index pending is admission/projection only.
use anyhow::{Context,ensure,Result};
use std::{fs::File,path::Path};
use cloudsync_base::{model::{self,Workspace},native_replacement::{NativeReplacementIntent,NativeReplacementReceipt,NativeReplacementReservation,NativeBoundCandidate},
    native_replacement_journal::{ReplacementJournal,Phase},managed_local_security as security};
use cloudsync_engine::index::{Index,Pending};

#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReceivingProof{physical:String,acl:String}
impl ReceivingProof{
    pub(crate) fn capture(w:&Workspace,stage:&str,file:&File)->Result<Self>{
        owner(w)?;
        ensure!(stage.strip_prefix("download-").is_some_and(model::valid_hash),"invalid Client receiving stage");
        let path=w.work.join(stage);
        security::locked_id(file)?;security::locked_path_matches(file,&path)?;
        let proof=Self{physical:security::full_file_identity_handle(file)?,acl:security::acl_fingerprint_handle(file)?};
        owner(w)?;proof.validate()?;Ok(proof)
    }
    pub(crate) fn validate(&self)->Result<()>{
        ensure!(self.physical.split_once(':').is_some_and(|(v,i)|v.len()==16&&i.len()==32
            &&v.bytes().chain(i.bytes()).all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))
            &&model::valid_hash(&self.acl),"invalid native receiving proof");Ok(())
    }
    pub(crate) fn verify_held(&self,path:&Path,file:&File)->Result<()>{
        self.validate()?;security::locked_path_matches(file,path)?;
        ensure!(security::full_file_identity_handle(file)?==self.physical&&security::acl_fingerprint_handle(file)?==self.acl,
            "native receiving stage identity/ACL changed");Ok(())
    }
    pub(crate) fn acl(&self)->&str{&self.acl}
    pub(crate) fn require_original_volume(&self,original:&str)->Result<()>{
        self.validate()?;
        ensure!(original.split_once(':').is_some_and(|(v,i)|v.len()==16&&i.len()==32
            &&v.bytes().chain(i.bytes()).all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))
            &&original.split_once(':').map(|v|v.0)==self.physical.split_once(':').map(|v|v.0),
            "pinned original/receiving native volumes differ; HOLD");Ok(())
    }
    pub(crate) fn validate_intent(&self,intent:&NativeReplacementIntent)->Result<()>{
        self.validate()?;intent.require_client_receiving_identity(&self.physical,&self.acl)
    }
}
fn owner(w:&Workspace)->Result<()>{w.require_exclusive_owner()?;w.verify()}
fn scope(w:&Workspace)->Result<String>{model::native_client_replacement::scope(w)}
fn existing_journal(w:&Workspace)->Result<Option<ReplacementJournal>>{
    model::native_client_replacement::open_journal(w,false)
}
fn journal(w:&Workspace,create:bool)->Result<ReplacementJournal>{
    model::native_client_replacement::open_journal(w,create)?.context("pinned Client replacement journal unavailable; retain")
}
fn operation(p:&Pending)->Result<String>{
    ensure!(p.mutation.is_none()&&model::valid_path(&p.apply.path)&&p.apply.old.kind=="file"&&p.apply.new.kind=="file"
        &&p.apply.old.valid()&&p.apply.new.valid()&&!p.apply.old.same(&p.apply.new)&&!p.apply.old.file_key.is_empty()
        &&p.apply.stage==format!("download-{}",model::digest(format!("{}\0{}",p.apply.path,p.apply.new.hash).as_bytes())),
        "invalid pinned Client replacement pending");
    cloudsync_base::history_id::backup_id(&p.apply.backup).context("Client replacement history admission missing")?;
    Ok(model::digest(&serde_json::to_vec(&("native-client-pinned-replacement-operation-v1",p))?))
}
pub(crate) fn history_id(p:&Pending)->Result<String>{
    cloudsync_base::history_id::independent_history_id(&p.apply.backup).context("Client replacement history identity absent")
}
pub(crate) fn validate_pending(p:&Pending,intent:&NativeReplacementIntent)->Result<()>{
    intent.validate_client_projection(&operation(p)?,&p.apply.path,&format!("retired-{}",history_id(p)?),&p.apply.old,&p.apply.new,p)
}
pub(crate) fn prepare_intent(w:&Workspace,p:&Pending,proof:&ReceivingProof)->Result<NativeReplacementIntent>{
    let op=operation(p)?;let scope=scope(w)?;
    let intent=NativeReplacementIntent::prepare_client_download(&w.root,&w.work,&scope,&op,&p.apply.path,&history_id(p)?,
        &p.apply.old,&p.apply.new,&proof.physical,&proof.acl,p,&||owner(w))?;
    validate_pending(p,&intent)?;
    // Ensures existing owner schema before Index writes Ready. No native
    // operation is allowed to arm until the shared prepared row is durable.
    journal(w,true)?;Ok(intent)
}
/// Only the exact Index Ready tag can reserve a missing shared record.
/// A missing row/module after durable Index Armed is never reconstructed.
pub(crate) fn reserve_ready(w:&Workspace,p:&Pending,intent:&NativeReplacementIntent)->Result<()>{
    validate_pending(p,intent)?;
    let op=operation(p)?;let mut journal=journal(w,false)?;
    if !journal.operation_present(&op,&p.apply.path)?{journal.reserve(&op,&p.apply.path,intent)?;}
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,&p.apply.path)?;
    ensure!(&record.intent==intent&&record.phase==Phase::Prepared&&record.receipt.is_none(),
        "Client replacement Ready/Prepared authority differs; retain");
    Ok(())
}
pub(crate) fn recover_armed(w:&Workspace,p:&Pending,intent:&NativeReplacementIntent)->Result<()>{
    validate_pending(p,intent)?;
    let op=operation(p)?;let mut journal=journal(w,false)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,&p.apply.path)?;
    ensure!(&record.intent==intent,"pinned Client replacement Armed native intent differs");
    intent.recover(&mut journal,&||owner(w),&mut |_|Ok(()))?;Ok(())
}
/// CF adapter holds a verified resident pinned replacement, which is no
/// longer an ordinary file. The shared native receipt independently binds
/// its full physical ID and the exact old archive for the Index transaction.
pub(crate) fn hold_pinned_history(w:&Workspace,p:&Pending,intent:&NativeReplacementIntent,visible:&File)->Result<File>{
    validate_pending(p,intent)?;let op=operation(p)?;
    let journal=journal(w,false)?;
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,&p.apply.path)?;
    ensure!(&record.intent==intent&&record.phase==Phase::Committed,"native Client pinned replacement not committed for Index");
    intent.hold_client_pinned_archive(&record.receipt.context("Client pinned native receipt absent")?,w,&p.apply.old,&p.apply.new,p,visible,&||owner(w))
}
fn project_one(journal:&mut ReplacementJournal,db:&Index,op:&str,target:&str,intent:&NativeReplacementIntent)->Result<()>{
    let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,target)?;
    ensure!(&record.intent==intent&&matches!(record.phase,Phase::Committed|Phase::Projected),"Client replacement native projection differs");
    let receipt=record.receipt.context("Client replacement native receipt absent")?;
    let leaf=intent.history_leaf_for_projection();let id=cloudsync_base::history_id::backup_id(leaf).context("Client history leaf invalid")?;
    let row=crate::storage::version(db,id)?;
    ensure!(row.id==id&&row.path==target,"Client replacement exact derived history row differs");
    let projection=intent.client_history_projection(op,target,leaf,&row.entry)?;
    if record.phase==Phase::Projected{
        ensure!(record.projection.as_deref()==Some(projection.as_str()),"Client replacement history projection differs");return Ok(())
    }
    journal.projected(op,&receipt,&projection)
}
pub(crate) fn project_index(w:&Workspace,db:&Index,p:&Pending,intent:&NativeReplacementIntent)->Result<()>{
    validate_pending(p,intent)?;let mut journal=journal(w,false)?;

    project_one(&mut journal,db,&operation(p)?,&p.apply.path,intent)
}
/// Only direct pinned intents belong to this projection adapter. Ordinary
/// peer Reservation/Bound candidates remain solely in their common adapter.
/// A missing history row never grants permission to replay a positive move.
pub(crate) fn reconcile_projections(w:&Workspace,db:&Index)->Result<()>{
    if db.pending()?.is_some(){return Ok(())}
    let Some(mut journal)=existing_journal(w)? else{return Ok(())};
    let mut after=String::new();
    loop{
        let page=journal.active_target_page(&after)?;if page.is_empty(){break}
        for (op,target) in page{
            after=op.clone();
            let record=match journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(&op,&target){
                Ok(v)=>v,
                Err(err)=>{
                    // Unsealed ordinary reservations use a different journal
                    // dialect. Only verified candidate rows may be skipped.
                    if journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(&op,&target).is_ok(){continue}
                    return Err(err)
                }
            };
            if record.intent.client_download_stage_name().is_none(){continue}
            ensure!(record.phase==Phase::Committed,"pinned Client replacement not settled by exact tagged recovery; retain");
            project_one(&mut journal,db,&op,&target,&record.intent)?;
        }
    }
    Ok(())
}
