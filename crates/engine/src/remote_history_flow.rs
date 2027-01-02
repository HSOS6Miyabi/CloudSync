//! Shared ordinary-file history operation. Drivers supply exact primitives;
 //! no policy, timestamp layout, retention, confirmation or replay logic
 //! lives in a driver. Packed/Split references have their own catalog workflow.
use super::*;
use crate::remote_history_transport::{HistoryTransport,HistoryObjectReceipt};
use cloudsync_base::remote_history::{CurrentFileVersion,HistoryStatus,HistoryInventory,PurgePreview};
pub(super) fn ensure_workflow_schema(conn:&mut Connection)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_replace_source",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_replace_source(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,receipt BLOB,receipt_b3 TEXT,PRIMARY KEY(scope,op),CHECK((receipt IS NULL)=(receipt_b3 IS NULL))) WITHOUT ROWID;")?;Ok(())
 })?;
 cloudsync_workspace_state::ensure_schema(conn,"remote_history_replace_projection",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_history_replace_projection(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,path_guard TEXT NOT NULL,logical_id TEXT NOT NULL,sequence INTEGER NOT NULL,terminal TEXT NOT NULL,projected TEXT,PRIMARY KEY(scope,op)) WITHOUT ROWID;
    CREATE UNIQUE INDEX remote_history_projection_pending ON remote_history_replace_projection(scope,path_guard) WHERE projected IS NULL;
    CREATE INDEX remote_history_intent_path_all ON remote_history_intent(scope,path_guard,phase);")?;Ok(())
 })
}
/// Small durable link to the already persisted replacement and identity
/// receipts, not another copy of the catalog or payload.
pub(super) fn require_no_pending_projection(conn:&Connection,scope:[u8;32],owner:[u8;32],relative:&str)->Result<()>{
 let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_replace_projection WHERE scope=?1 AND path_guard=?2 AND (owner<>?3 OR projected IS NULL)) OR EXISTS(SELECT 1 FROM remote_history_intent i LEFT JOIN remote_history_replace_projection p ON p.scope=i.scope AND p.op=i.op WHERE i.scope=?1 AND i.path_guard=?2 AND i.phase=4 AND p.op IS NULL)",params![hex(scope),relative.to_lowercase(),hex(owner)],|r|r.get(0))?;
 ensure!(!pending,"history replacement index projection unresolved; HOLD");super::group::require_no_pending_reactivation_projection(conn,scope,owner,relative)
}
#[doc(hidden)] pub struct ConfirmedHistoryProjection{scope:[u8;32],owner:[u8;32],op:String,prior:crate::remote_history_logical_identity::LogicalIdentity,current:crate::remote_history_logical_identity::LogicalIdentity,publication:VerifiedReplacement,source:ReplacementSourcePlan}
impl ConfirmedHistoryProjection{
 #[doc(hidden)] pub fn op(&self)->&str{&self.op}
 #[doc(hidden)] pub fn prior(&self)->&crate::remote_history_logical_identity::LogicalIdentity{&self.prior}
 #[doc(hidden)] pub fn current(&self)->&crate::remote_history_logical_identity::LogicalIdentity{&self.current}
 #[doc(hidden)] pub fn publication(&self)->&VerifiedReplacement{&self.publication}
 #[doc(hidden)] pub fn source(&self)->&ReplacementSourcePlan{&self.source}
}
impl HistoryJournal{
 /// Pending projection discovery uses the partial unique index; only
 /// explicitly durable unsettled operations are visited, never live files.
 /// A LEFT JOIN makes orphaned receipt links fail closed, not disappear.
 #[doc(hidden)] pub fn pending_history_projection_paths(&self,limit:usize)->Result<Vec<String>>{
  ensure!((1..=256).contains(&limit),"history projection query limit");
  let mut stmt=self.conn.prepare("SELECT p.path_guard,p.owner,p.op,p.terminal,i.raw,i.b3,i.phase,i.final_proof FROM remote_history_replace_projection p LEFT JOIN remote_history_intent i ON i.scope=p.scope AND i.op=p.op WHERE p.scope=?1 AND p.projected IS NULL ORDER BY p.path_guard LIMIT ?2")?;
  let rows=stmt.query_map(params![hex(self.scope),limit],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?,r.get::<_,Option<Vec<u8>>>(4)?,r.get::<_,Option<String>>(5)?,r.get::<_,Option<i64>>(6)?,r.get::<_,Option<String>>(7)?)))?;
  let mut out=Vec::new();
  for row in rows{let(guard,owner,op,terminal,raw,b3,phase,proof)=row?;
   ensure!(owner==hex(self.owner)&&op_id(&op)&&phase==Some(4)&&proof.as_ref()==Some(&terminal)&&blake3::Hash::from_hex(&terminal).is_ok(),"history projection link differs");
   let intent:ArchiveIntent=decode(&raw.context("history projection intent absent")?,&b3.context("history projection intent digest absent")?)?;
   ensure!(intent.original_relative.to_lowercase()==guard,"history projection logical path differs");
   out.push(intent.original_relative);
  }
  Ok(out)
 }
 #[doc(hidden)] pub fn confirmed_history_projection(&self,relative:&str)->Result<Option<ConfirmedHistoryProjection>>{
  let row:Option<(String,String,String,u64,String,Vec<u8>,String,Vec<u8>,String)>=self.conn.query_row("SELECT p.owner,p.op,p.logical_id,p.sequence,p.terminal,s.receipt,s.receipt_b3,s.raw,s.b3 FROM remote_history_replace_projection p JOIN remote_history_replace_source s ON s.scope=p.scope AND s.owner=p.owner AND s.op=p.op JOIN remote_history_intent i ON i.scope=p.scope AND i.op=p.op WHERE p.scope=?1 AND p.path_guard=?2 AND p.projected IS NULL AND i.phase=4 AND i.final_proof=p.terminal",params![hex(self.scope),relative.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?))).optional()?;
  let Some((owner,op,id,seq,terminal,raw,b3,source_raw,source_b3))=row else{require_no_pending_projection(&self.conn,self.scope,self.owner,relative)?;return Ok(None)};
  ensure!(owner==hex(self.owner),"replacement projection owner differs");
  let logical_id=*blake3::Hash::from_hex(id)?.as_bytes();let proof=*blake3::Hash::from_hex(terminal)?.as_bytes();
  let publication:VerifiedReplacement=decode(&raw,&b3)?;
  let source:ReplacementSourcePlan=decode(&source_raw,&source_b3)?;
  ensure!(source.logical_id==logical_id&&source.relative==relative&&identity(&source.native_source_identity)&&source.source_proof!=[0;32]&&source.logical_bytes==publication.logical_bytes&&source.logical_blake3==publication.logical_blake3,"replacement projection retained source proof differs");
  let(prior,current)=crate::remote_history_logical_identity::require_settled_replace(&self.conn,self.scope,self.owner,logical_id,seq,proof)?;
  ensure!(prior.member.logical_relative==relative&&publication.logical_id==logical_id&&publication.exact_publication_proof==proof&&publication.membership()?==current.member,"replacement projection membership differs");
  Ok(Some(ConfirmedHistoryProjection{scope:self.scope,owner:self.owner,op,prior,current,publication,source}))
 }
 #[doc(hidden)] pub fn settle_history_projected(&mut self,ticket:&ConfirmedHistoryProjection,index_projection_proof:[u8;32])->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner&&index_projection_proof!=[0;32],"replacement projection owner/proof differs");
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let(prior,current)=crate::remote_history_logical_identity::require_settled_replace(&tx,self.scope,self.owner,ticket.current.logical_id,ticket.current.sequence,ticket.publication.exact_publication_proof)?;
  ensure!(prior==ticket.prior&&current==ticket.current,"replacement projection CAS predecessor changed");
  ensure!(tx.execute("UPDATE remote_history_replace_projection SET projected=?6 WHERE scope=?1 AND owner=?2 AND op=?3 AND sequence=?4 AND terminal=?5 AND projected IS NULL",params![hex(self.scope),hex(self.owner),ticket.op,ticket.current.sequence,hex(ticket.publication.exact_publication_proof),hex(index_projection_proof)])?==1,"replacement projection CAS refused");
  tx.commit()?;Ok(())
 }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplacementSourcePlan{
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
pub struct VerifiedReplacement{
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
#[doc(hidden)] pub struct ArmedReplacementPublication{scope:[u8;32],owner:[u8;32],op:String,source:ReplacementSourcePlan}
impl ArmedReplacementPublication{
 #[doc(hidden)] pub fn scope(&self)->[u8;32]{self.scope}
 #[doc(hidden)] pub fn owner(&self)->[u8;32]{self.owner}
 #[doc(hidden)] pub fn op(&self)->&str{&self.op}
 #[doc(hidden)] pub fn source(&self)->&ReplacementSourcePlan{&self.source}
}
#[doc(hidden)] pub struct HistoryReplaceOutcome{pub archived:ArchivedVersion,pub current:VerifiedReplacement,pub needs_source_rescan:bool}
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
  let next=ids::settle(&tx,&prior,ids::IdentityAction::Replace,Some(current.membership()?),current.exact_publication_proof)?;
  tx.execute("INSERT INTO remote_history_replace_projection(scope,owner,op,path_guard,logical_id,sequence,terminal) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![scope,hex(self.owner),op,intent.original_relative.to_lowercase(),hex(next.logical_id),next.sequence,hex(current.exact_publication_proof)])?;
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
 op:&str,old:&CurrentFileVersion,unix_ms:u64,source:&ReplacementSourcePlan,source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedReplacementPublication)->Result<VerifiedReplacement>,
)->Result<HistoryReplaceOutcome>{
 let(outcome,())=archive_then_replace_held(journal,transport,qualification,status,op,old,unix_ms,source,source_fence,
  |ticket|Ok((publish_once(ticket)?,())),|_,current|transport.observe_original(&current.object.relative)?.context("published current absent"))?;
 Ok(outcome)
}
/// Same common workflow for an exclusive publisher. The real newly published
/// native file remains held through its exact readback, journal completion
/// and existing index projection. No path reopen or second payload read.
pub fn archive_then_replace_held<T:HistoryTransport,L>(
 journal:&mut HistoryJournal,transport:&T,qualification:&QualifiedHistoryMove,status:&HistoryStatus,
 op:&str,old:&CurrentFileVersion,unix_ms:u64,source:&ReplacementSourcePlan,mut source_fence:impl FnMut(&ReplacementSourcePlan)->Result<()>,
 publish_once:impl FnOnce(ArmedReplacementPublication)->Result<(VerifiedReplacement,L)>,
 verify_held:impl FnOnce(&L,&VerifiedReplacement)->Result<HistoryObjectReceipt>,
)->Result<(HistoryReplaceOutcome,L)>{
 require_transport(journal,transport)?;qualification.require_scope(transport.scope())?;
 ensure!(status.enabled&&status.requested&&status.max_versions.is_some_and(|n|n>0)&&status.native_move==cloudsync_base::remote_history::MoveEvidence::Qualified,"history replacement not enabled/qualified");
 let proof=transport.root();
 let intent=ArchiveIntent{logical_id:old.logical_id,original_relative:old.relative.clone(),archive_relative:archive_path(&old.relative,unix_ms)?,unix_ms,old_id:old.object_id.clone(),old_version:old.object_version.clone(),stored_bytes:old.stored_bytes,after:AfterArchive::Replace};
 source.validate(&intent)?;transport.validate_current_layout(&journal.require_current_ordinary_member(old)?)?;source_fence(source)?;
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
 let(current,lease)=publish_once(publish)?;current.validate(source,&intent,&archived)?;
 transport.validate_publication_layout(&current.object.relative,&current.stored_relative)?;
 let readback=verify_held(&lease,&current)?;
 exact(&readback,&current.object.relative,&current.object.object_id,&current.object.object_version,current.object.stored_bytes)?;
 journal.settle_replacement_publication(proof,op,&intent,source,&archived,&current)?;
 // A concurrent new edit after positive publication needs a new reconcile;
 // it cannot erase real settled remote evidence or cause rollback/overwrite.
 let needs_source_rescan=source_fence(source).is_err();
 Ok((HistoryReplaceOutcome{archived,current,needs_source_rescan},lease))
}
/// Actual complete archived inventory: metadata-only durable rows are NOT
/// enough; match every independently complete transport object exactly.
#[cfg(test)]
pub(crate) mod history_read_meter{
 use std::cell::Cell;
 #[derive(Clone,Copy,Debug,Default)]
 pub(crate) struct Counts{pub database_censuses:usize,pub transport_censuses:usize,pub native_passes:usize,pub native_leaf_observations:usize}
 thread_local!{static COUNTS:Cell<Counts>=Cell::new(Counts::default());}
 pub(crate) fn reset(){COUNTS.with(|c|c.set(Counts::default()))}
 pub(crate) fn read()->Counts{COUNTS.with(Cell::get)}
 fn add(f:impl FnOnce(&mut Counts)){COUNTS.with(|c|{let mut v=c.get();f(&mut v);c.set(v)})}
 pub(super) fn db(){add(|v|v.database_censuses+=1)}
 pub(super) fn transport(){add(|v|v.transport_censuses+=1)}
 pub(crate) fn native_pass(){add(|v|v.native_passes+=1)}
 pub(crate) fn native_leaf(){add(|v|v.native_leaf_observations+=1)}
}
pub fn observe_history_inventory<T:HistoryTransport>(journal:&HistoryJournal,transport:&T)->Result<HistoryInventory>{
 require_transport(journal,transport)?;let proof=transport.root();
 #[cfg(test)] history_read_meter::db();
 let(seq,records)=journal.archive_metadata_census(proof)?;
 #[cfg(test)] history_read_meter::transport();
 let actual=transport.list_complete(journal)?;
 finish_owned_history_inventory(transport.scope(),transport.owner(),seq,records,actual,||journal.archive_metadata_census(proof))
}
/// Existing qualified local read-only owner borrows one SDK snapshot.
/// The same complete native double census and exact record matcher is used;
/// no writer/root creation or nested SQLite transaction, no payload read.
#[cfg(windows)]
pub fn observe_history_inventory_readonly(journal:&HistoryReadView<'_>,
 transport:&crate::remote_history_transport::local::LocalHistoryTransport)->Result<HistoryInventory>{
 ensure!(journal.scope()==transport.scope()&&journal.owner()==transport.owner(),"history readonly inventory owner/scope differs");
 let proof=transport.root();
 #[cfg(test)] history_read_meter::db();
 let(seq,records)=journal.archive_metadata_census(proof)?;
 #[cfg(test)] history_read_meter::transport();
 let actual=transport.list_complete_readonly(journal)?;
 finish_owned_history_inventory(transport.scope(),transport.owner(),seq,records,actual,||journal.archive_metadata_census(proof))
}
fn finish_owned_history_inventory(scope:[u8;32],owner:[u8;32],seq:u64,records:Vec<ArchivedVersion>,actual:Vec<HistoryObjectReceipt>,
 again:impl FnOnce()->Result<(u64,Vec<ArchivedVersion>)>)->Result<HistoryInventory>{
 ensure!(actual.len()==records.len(),"owned archive census count differs");
 let mut by_path=std::collections::BTreeMap::new();for item in &actual{item.validate()?;ensure!(by_path.insert(item.relative.as_str(),item).is_none(),"archive duplicate exact path")}
 for record in &records{let item=by_path.remove(record.archive_relative.as_str()).context("recorded archive missing")?;exact(item,&record.archive_relative,&record.object_id,&record.object_version,record.stored_bytes)?;}
 ensure!(by_path.is_empty(),"archive inventory changed during observation");
 // Native receipt rows were all matched against the first metadata census.
 // Release them before the independent second census and compare borrowed
 // vectors, not a third clone of every metadata record.
 drop(by_path);drop(actual);
 #[cfg(test)] history_read_meter::db();
 let(after_sequence,after_records)=again()?;
 ensure!(after_sequence==seq&&after_records==records,"archive inventory changed during observation");
 drop(after_records);
 HistoryInventory::from_complete_observation(scope,owner,seq,records,true)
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
 execute_history_purge_records(journal,transport,qualification,&records,operation_ids,|_,_,_,_,_|Ok(()))
}
/// A compact positive terminal receipt for an actual owned archived version.
/// No provider locator or raw record is returned over owner IPC.
#[derive(Clone,Debug,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct HistoryPurgeMemberReceipt{
 pub op:String,pub record_digest:String,pub exact_absence:[u8;32],pub stored_bytes:Option<u64>,
}
fn execute_history_purge_records<T:HistoryTransport>(journal:&mut HistoryJournal,transport:&T,qualification:&QualifiedPermanentDelete,
 records:&[ArchivedVersion],operation_ids:&[String],mut settled:impl FnMut(&HistoryJournal,&ScopeProof,&str,&ArchivedVersion,[u8;32])->Result<()>)->Result<usize>{
 ensure!(records.len()==operation_ids.len()&&operation_ids.iter().all(|v|op_id(v))&&operation_ids.iter().collect::<std::collections::BTreeSet<_>>().len()==operation_ids.len(),"purge op identities incomplete/duplicate");
 for(record,op)in records.iter().zip(operation_ids){
  let observed=transport.observe_archive(journal,&record.archive_relative)?.context("purge target absent or drifted")?;
  exact(&observed,&record.archive_relative,&record.object_id,&record.object_version,record.stored_bytes)?;
  let proof=transport.root();journal.reserve_purge(proof,qualification,op,record)?;
  let ticket=journal.arm_purge(proof,qualification,op,record)?;
  let absent=transport.purge_version(journal,ticket,qualification)?;
  ensure!(absent!=[0;32]&&transport.observe_archive(journal,&record.archive_relative)?.is_none(),"permanent deletion actual absence not verified");
  journal.confirm_permanent_purge(proof,op,record,absent)?;
  settled(journal,proof,op,record,absent)?;
 }
 Ok(records.len())
}
/// Explicit all-owned-history purge, using the same one fresh independently
/// complete inventory as the confirmed UI preview. Current live objects and
/// recycle groups never enter this path. Revalidate each exact archive under
/// the transport before durable arm. Any partial result is an error.
pub fn apply_history_purge_from_observed<T:HistoryTransport>(
 journal:&mut HistoryJournal,transport:&T,qualification:&QualifiedPermanentDelete,
 inventory:&HistoryInventory,preview:&PurgePreview,irreversible_confirmed:bool,operation_ids:&[String],
)->Result<Vec<HistoryPurgeMemberReceipt>>{
 require_transport(journal,transport)?;qualification.require_scope(transport.scope())?;
 inventory.require_binding(transport.scope(),transport.owner())?;
 let records=inventory.confirmed_purge(preview,irreversible_confirmed)?;
 let mut receipts=Vec::new();
 execute_history_purge_records(journal,transport,qualification,&records,operation_ids,|journal,proof,op,record,absent|{
  journal.require_owned_root(proof)?;
  let(raw,b3)=canonical(record)?;let scope=hex(journal.scope);
  let terminal:bool=journal.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_purge p JOIN remote_history_archive a ON a.scope=p.scope AND a.archive_guard=p.archive_guard WHERE p.scope=?1 AND p.op=?2 AND p.phase=2 AND p.raw=?3 AND p.b3=?4 AND p.final_proof=?5 AND a.purged=1 AND a.raw=?3 AND a.b3=?4)",
    params![scope,op,raw,b3,hex(absent)],|r|r.get(0))?;
  ensure!(terminal&&absent!=[0;32],"owned archive terminal purge receipt changed");
  receipts.push(HistoryPurgeMemberReceipt{op:op.into(),record_digest:b3,exact_absence:absent,stored_bytes:record.stored_bytes});Ok(())
 })?;
 ensure!(receipts.len()==records.len(),"owned history purge not entirely settled");Ok(receipts)
}
