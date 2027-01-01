//! Shared ordinary-file history operation. Drivers supply exact primitives;
 //! no policy, timestamp layout, retention, confirmation or replay logic
 //! lives in a driver. Packed/Split references have their own catalog workflow.
use super::*;
use crate::remote_history_transport::{HistoryTransport,HistoryObjectReceipt};
use cloudsync_base::remote_history::{CurrentFileVersion,HistoryStatus,HistoryInventory,PurgePreview};
pub(super) fn ensure_workflow_schema(conn:&mut Connection)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_replace_source",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_replace_source(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,receipt BLOB,receipt_b3 TEXT,PRIMARY KEY(scope,op),CHECK((receipt IS NULL)=(receipt_b3 IS NULL))) WITHOUT ROWID;")?;Ok(())
 })
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReplacementSourcePlan{
 pub logical_id:[u8;32],pub relative:String,pub native_source_identity:String,
 pub logical_bytes:u64,pub logical_blake3:[u8;32],pub source_proof:[u8;32],
}
impl ReplacementSourcePlan{
 fn validate(&self,intent:&ArchiveIntent)->Result<()>{
  ensure!(self.logical_id==intent.logical_id&&self.relative==intent.original_relative&&identity(&self.native_source_identity)&&self.logical_blake3!=[0;32]&&self.source_proof!=[0;32],"replacement source plan not exact");Ok(())
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifiedReplacement{
 pub logical_id:[u8;32],pub logical_bytes:u64,pub logical_blake3:[u8;32],
 pub object:HistoryObjectReceipt,pub stored_relative:String,pub exact_publication_proof:[u8;32],
}
impl VerifiedReplacement{
 pub(crate) fn membership(&self)->Result<crate::remote_history_logical_identity::PublishedMember>{
  self.object.validate()?;
  ensure!(wps365_sdk::model::valid_path(&self.stored_relative)&&!wps365_sdk::model::has_reserved_dot_segment(&self.stored_relative),"actual published physical path missing");
  Ok(crate::remote_history_logical_identity::PublishedMember{logical_relative:self.object.relative.clone(),logical_len:self.logical_bytes,logical_b3:self.logical_blake3,committed_membership_proof:self.exact_publication_proof,
   stored:crate::remote_history_logical_identity::StoredMember::Ordinary{stored_relative:self.stored_relative.clone(),object_id:self.object.object_id.clone(),object_version:self.object.object_version.clone(),stored_bytes:self.object.stored_bytes.context("replacement actual stored extent missing")?}})
 }
 fn validate(&self,source:&ReplacementSourcePlan,intent:&ArchiveIntent,archive:&ArchivedVersion)->Result<()>{
  self.object.validate()?;
  ensure!(self.logical_id==source.logical_id&&self.logical_bytes==source.logical_bytes&&self.logical_blake3==source.logical_blake3&&self.object.relative==intent.original_relative&&self.object.object_id!=archive.object_id&&self.exact_publication_proof!=[0;32],"replacement logical/current readback differs");Ok(())
 }
}
/// Consumed by the actual existing new-version publisher. Source is held by
/// caller under normal nonexclusive read/identity fence; no full copy.
pub(crate) struct ArmedReplacementPublication{scope:[u8;32],owner:[u8;32],op:String,source:ReplacementSourcePlan}
impl ArmedReplacementPublication{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn op(&self)->&str{&self.op}
 pub(crate) fn source(&self)->&ReplacementSourcePlan{&self.source}
}
pub(crate) struct HistoryReplaceOutcome{pub archived:ArchivedVersion,pub current:VerifiedReplacement,pub needs_source_rescan:bool}
impl HistoryJournal{
 fn bind_replacement_source(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,source:&ReplacementSourcePlan)->Result<()>{
  source.validate(intent)?;ensure!(self.phase(proof,op,intent)?==ArchivePhase::Prepared,"replacement source must be bound before archive dispatch");
  let(raw,b3)=canonical(source)?;self.conn.execute("INSERT INTO remote_history_replace_source(scope,owner,op,raw,b3) VALUES(?1,?2,?3,?4,?5)",params![hex(self.scope),hex(self.owner),op,raw,b3])?;Ok(())
 }
 fn require_replacement_source(&self,op:&str,source:&ReplacementSourcePlan)->Result<()>{
  let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT raw,b3 FROM remote_history_replace_source WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(self.scope),hex(self.owner),op],|r|Ok((r.get(0)?,r.get(1)?)))?;
  ensure!(&decode::<ReplacementSourcePlan>(&raw,&b3)?==source,"replacement source changed");Ok(())
 }
 fn arm_replacement_publication(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,source:&ReplacementSourcePlan)->Result<ArmedReplacementPublication>{
  self.require_replacement_source(op,source)?;source.validate(intent)?;self.arm_new_mutation(proof,op,intent)?;
  Ok(ArmedReplacementPublication{scope:self.scope,owner:self.owner,op:op.into(),source:source.clone()})
 }
 /// Positive immutable receipt is retained atomically with settled phase.
 /// Reconciliation of an armed unknown may call only this after actual exact
 /// provider readback; no second body publish ticket can be issued.
 pub(crate) fn settle_replacement_publication(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,source:&ReplacementSourcePlan,archive:&ArchivedVersion,current:&VerifiedReplacement)->Result<()>{
  self.require_owned_root(proof)?;self.require_replacement_source(op,source)?;source.validate(intent)?;current.validate(source,intent,archive)?;
  let(raw,b3)=canonical(intent)?;let(a,ab)=canonical(archive)?;let(s,sb)=canonical(source)?;let(c,cb)=canonical(current)?;
  let scope=hex(self.scope);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  ensure!(tx.execute("UPDATE remote_history_replace_source SET receipt=?6,receipt_b3=?7 WHERE scope=?1 AND owner=?2 AND op=?3 AND raw=?4 AND b3=?5 AND receipt IS NULL",params![scope,hex(self.owner),op,s,sb,c,cb])?==1,"replacement receipt CAS refused");
  ensure!(tx.execute("UPDATE remote_history_intent SET phase=4,final_proof=?6 WHERE scope=?1 AND op=?2 AND raw=?3 AND b3=?4 AND archive=?5 AND archive_b3=?7 AND phase=3",params![scope,op,raw,b3,a,hex(current.exact_publication_proof),ab])?==1,"replacement settle CAS refused");
  use crate::remote_history_logical_identity as ids;
  let prior=ids::require_ordinary_version(&tx,self.scope,self.owner,intent.logical_id,&intent.original_relative,&intent.old_id,&intent.old_version,intent.stored_bytes,ids::IdentityState::Live)?;
  ids::settle(&tx,&prior,ids::IdentityAction::Replace,Some(current.membership()?),current.exact_publication_proof)?;
  tx.commit()?;Ok(())
 }
}
fn require_transport<T:HistoryTransport>(journal:&HistoryJournal,transport:&T)->Result<()>{
 ensure!(transport.scope()==journal.scope&&transport.owner()==journal.owner,"history transport owner mismatch");
 journal.require_owned_root(transport.root())
}
fn exact(a:&HistoryObjectReceipt,relative:&str,id:&str,version:&str,bytes:Option<u64>)->Result<()>{
 a.validate()?;ensure!(a.relative==relative&&a.object_id==id&&a.object_version==version&&bytes.is_none_or(|n|a.stored_bytes==Some(n)),"history live object/version differs");Ok(())
}
/// Ordinary existing-file replacement only. Transport supplies exact native
/// move. Existing publisher must consume the one-use ticket and independently
/// verify no-clobber, logical proof and final object receipt. Unknown after
/// dispatch never replays or falls back to a copy or ordinary overwrite.
pub(crate) fn archive_then_replace<T:HistoryTransport>(
 journal:&mut HistoryJournal,transport:&T,qualification:&QualifiedHistoryMove,status:&HistoryStatus,
 op:&str,old:&CurrentFileVersion,unix_ms:u64,source:&ReplacementSourcePlan,mut source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedReplacementPublication)->Result<VerifiedReplacement>,
)->Result<HistoryReplaceOutcome>{
 require_transport(journal,transport)?;qualification.require_scope(transport.scope())?;
 ensure!(status.enabled&&status.requested&&status.max_versions.is_some_and(|n|n>0)&&status.native_move==cloudsync_base::remote_history::MoveEvidence::Qualified,"history replacement not enabled/qualified");
 let proof=transport.root();
 let intent=ArchiveIntent{logical_id:old.logical_id,original_relative:old.relative.clone(),archive_relative:archive_path(&old.relative,unix_ms)?,unix_ms,old_id:old.object_id.clone(),old_version:old.object_version.clone(),stored_bytes:old.stored_bytes,after:AfterArchive::Replace};
 source.validate(&intent)?;source_fence(source)?;
 let actual=transport.observe_original(&old.relative)?.context("history predecessor absent")?;exact(&actual,&old.relative,&old.object_id,&old.object_version,old.stored_bytes)?;
 ensure!(transport.observe_archive(journal,&intent.archive_relative)?.is_none(),"history target occupied; choose different timestamp only before dispatch");
 journal.reserve_archive(proof,qualification,op,&intent)?;journal.bind_replacement_source(proof,op,&intent,source)?;
 source_fence(source)?;let ticket=journal.arm_archive(proof,qualification,op,&intent)?;
 let moved=transport.move_old(journal,ticket,qualification)?;moved.object.validate()?;
 ensure!(moved.object.relative==intent.archive_relative,"archive native result path differs");
 let archived=ArchivedVersion{logical_id:intent.logical_id,original_relative:intent.original_relative.clone(),archive_relative:intent.archive_relative.clone(),unix_ms:intent.unix_ms,object_id:moved.object.object_id,object_version:moved.object.object_version,stored_bytes:moved.object.stored_bytes};
 let observed=transport.observe_archive(journal,&intent.archive_relative)?.context("moved archive absent")?;exact(&observed,&archived.archive_relative,&archived.object_id,&archived.object_version,archived.stored_bytes)?;
 journal.record_archive(proof,op,&intent,&archived,moved.native_move_proof)?;
 ensure!(transport.observe_original(&old.relative)?.is_none(),"old current path unexpectedly occupied after exact archive");
 source_fence(source)?;ensure!(transport.observe_original(&old.relative)?.is_none(),"new publication target occupied");
 let publish=journal.arm_replacement_publication(proof,op,&intent,source)?;
 let current=publish_once(publish)?;current.validate(source,&intent,&archived)?;
 let readback=transport.observe_original(&old.relative)?.context("published current absent")?;
 exact(&readback,&current.object.relative,&current.object.object_id,&current.object.object_version,current.object.stored_bytes)?;
 journal.settle_replacement_publication(proof,op,&intent,source,&archived,&current)?;
 // A concurrent new edit after positive publication needs a new reconcile;
 // it cannot erase real settled remote evidence or cause rollback/overwrite.
 let needs_source_rescan=source_fence(source).is_err();
 Ok(HistoryReplaceOutcome{archived,current,needs_source_rescan})
}
/// Actual complete archived inventory: metadata-only durable rows are NOT
/// enough; match every independently complete transport object exactly.
pub(crate) fn observe_history_inventory<T:HistoryTransport>(journal:&HistoryJournal,transport:&T)->Result<HistoryInventory>{
 require_transport(journal,transport)?;let proof=transport.root();
 let(seq,records)=journal.archive_metadata_census(proof)?;
 let actual=transport.list_complete(journal)?;ensure!(actual.len()==records.len(),"owned archive census count differs");
 let mut by_path=std::collections::BTreeMap::new();for item in &actual{item.validate()?;ensure!(by_path.insert(item.relative.as_str(),item).is_none(),"archive duplicate exact path")}
 for record in &records{let item=by_path.remove(record.archive_relative.as_str()).context("recorded archive missing")?;exact(item,&record.archive_relative,&record.object_id,&record.object_version,record.stored_bytes)?;}
 ensure!(by_path.is_empty()&&journal.archive_metadata_census(proof)?==(seq,records.clone()),"archive inventory changed during observation");
 HistoryInventory::from_complete_observation(transport.scope(),transport.owner(),seq,records,true)
}
pub(crate) enum HistoryPurgeAction<'a>{AutomaticRetention{logical_id:[u8;32],max_versions:u32},ConfirmedRetention{max_versions:u32,preview:&'a PurgePreview,irreversible_confirmed:bool},ConfirmedAll{preview:&'a PurgePreview,irreversible_confirmed:bool}}
/// Automatic cap targets the exact logical file that just settled. Avoid
/// scanning every other user's historical directory or full remote inventory
/// on each normal upload. Actual root and EVERY owned record for this one
/// logical ID are checked, then only the oldest excess are selected.
fn observe_logical_history_excess<T:HistoryTransport>(journal:&HistoryJournal,transport:&T,logical_id:[u8;32],max_versions:u32)->Result<Vec<ArchivedVersion>>{
 require_transport(journal,transport)?;let proof=transport.root();
 let(sequence,records)=journal.archive_logical_metadata_census(proof,logical_id)?;
 for record in &records{
  let item=transport.observe_archive(journal,&record.archive_relative)?.context("own logical history missing")?;
  exact(&item,&record.archive_relative,&record.object_id,&record.object_version,record.stored_bytes)?;
 }
 ensure!(journal.archive_logical_metadata_census(proof,logical_id)?==(sequence,records.clone()),"logical history changed during actual inspection");
 // Internal one-logical planner, never returned as global purge inventory.
 HistoryInventory::from_complete_observation(transport.scope(),transport.owner(),sequence,records,true)?.excess_versions(max_versions)
}
/// Returns number of positively verified permanent deletions on full success.
/// On error previous successful per-member receipts remain durable; do not
/// claim a complete purge or retry an armed unknown. Auto cap follows actual
/// policy ONLY after positive new operation; explicit reduction/all is preview bound.
pub(crate) fn apply_history_purge<T:HistoryTransport>(journal:&mut HistoryJournal,transport:&T,qualification:&QualifiedPermanentDelete,status:&HistoryStatus,action:HistoryPurgeAction<'_>,operation_ids:&[String])->Result<usize>{
 require_transport(journal,transport)?;qualification.require_scope(transport.scope())?;
 let records=match action{
  HistoryPurgeAction::AutomaticRetention{logical_id,max_versions}=>{ensure!(status.enabled&&status.max_versions==Some(max_versions),"automatic retention requires effective current policy");observe_logical_history_excess(journal,transport,logical_id,max_versions)?},
  HistoryPurgeAction::ConfirmedRetention{max_versions,preview,irreversible_confirmed}=>observe_history_inventory(journal,transport)?.confirmed_retention(max_versions,preview,irreversible_confirmed)?,
  HistoryPurgeAction::ConfirmedAll{preview,irreversible_confirmed}=>observe_history_inventory(journal,transport)?.confirmed_purge(preview,irreversible_confirmed)?};
 ensure!(records.len()==operation_ids.len()&&operation_ids.iter().all(|v|op_id(v))&&operation_ids.iter().collect::<std::collections::BTreeSet<_>>().len()==operation_ids.len(),"purge op identities incomplete/duplicate");
 for(record,op)in records.iter().zip(operation_ids){
  let observed=transport.observe_archive(journal,&record.archive_relative)?.context("purge target absent or drifted")?;
  exact(&observed,&record.archive_relative,&record.object_id,&record.object_version,record.stored_bytes)?;
  let proof=transport.root();journal.reserve_purge(proof,qualification,op,record)?;
  let ticket=journal.arm_purge(proof,qualification,op,record)?;
  let absent=transport.purge_version(journal,ticket,qualification)?;
  ensure!(absent!=[0;32]&&transport.observe_archive(journal,&record.archive_relative)?.is_none(),"permanent deletion actual absence not verified");
  journal.confirm_permanent_purge(proof,op,record,absent)?;
 }
 Ok(records.len())
}
