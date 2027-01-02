//! Local-only replay of the settlement steps following an already durably
//! recorded positive provider receipt. Never constructs a permit, provider
//! request, restore ticket or permanent-delete authorization.
use super::*;
use crate::remote_history_journal::group::{PositiveRecycleRecoveryGroup,PositiveRecycleRecoveryMember};
use cloudsync_base::remote_history::HistoryGroupReceipt;
use rusqlite::Connection;

struct RecoveryFence{
 intent:StoredFenceIntent,
 raw:Vec<u8>,
 b3:String,
 state:RecycleFenceState,
 note:Option<String>,
 settled:Option<String>,
}

fn validate_intent(intent:&StoredFenceIntent)->Result<()>{
 ensure!(intent.scope!=[0;32]&&intent.owner!=[0;32]&&intent.fence_id!=[0;32]&&op_id(&intent.group_op)
  &&matches!(intent.action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle)
  &&identity(&intent.account_id)&&intent.account_id.len()<=512&&identity(&intent.root_id)&&intent.root_id.len()<=256
  &&identity(&intent.object_id)&&identity(&intent.expected_version)&&identity(&intent.expected_parent_id)
  &&intent.expected_parent_id!=intent.object_id&&identity(&intent.locator)&&intent.preflight_digest!=[0;32]
  &&intent.expires_ms<=i64::MAX as u64
  &&intent.expires_ms.checked_sub(intent.issued_ms).is_some_and(|ttl|(1..=RecycleMutationPermit::MAX_PERMIT_TTL_MS).contains(&ttl)),
  "recycle recovery invalid durable fence intent");
 crate::remote_recycle_transport::validate_strong_conditional_etag(&intent.expected_version)?;
 if intent.origin==RecycledGroupOrigin::Native{
  crate::remote_recycle_transport::forbid_account_wide_empty_trash_locator(&intent.locator)?;
 }
 if let Some(pre)=&intent.precondition{
  pre.validate(intent.origin,intent.action)?;
  ensure!(pre.object_id==intent.object_id&&pre.expected_version_etag==intent.expected_version
   &&pre.expected_parent_id==intent.expected_parent_id,"recycle recovery fence precondition differs");
  ensure!(compute_recycle_fence_id(intent.scope,intent.owner,&intent.account_id,&intent.root_id,intent.origin,
   &intent.group_op,intent.ordinal,intent.action,&intent.locator,pre,intent.preflight_digest,intent.issued_ms,intent.expires_ms)?==intent.fence_id,
   "recycle recovery original fence digest differs");
 }
 Ok(())
}

// Every materialized routing column must agree with the canonical intent.
// Query by group, not by the purported action/ordinal in a corrupt row.
fn load_group_fences(conn:&Connection,scope:[u8;32],owner:[u8;32],op:&str)->Result<Vec<RecoveryFence>>{
 if !fence_schema_present(conn)?{return Ok(Vec::new())}
 let mut stmt=conn.prepare("SELECT scope,owner,fence_id,group_op,ordinal,action,origin,account_id,root_id,
   object_id,expected_version,expected_parent_id,locator,state,issued_ms,expires_ms,raw,b3,outcome_note,settled_proof
   FROM remote_recycle_mutation_fence WHERE scope=?1 AND group_op=?2 ORDER BY ordinal,fence_id")?;
 let mut rows=stmt.query(params![hex(scope),op])?;
 let mut out=Vec::new();
 while let Some(r)=rows.next()?{
  let raw:Vec<u8>=r.get(16)?;let b3:String=r.get(17)?;
  let intent:StoredFenceIntent=decode(&raw,&b3)?;
  validate_intent(&intent)?;
  ensure!(intent.scope==scope&&intent.owner==owner&&intent.group_op==op
   &&r.get::<_,String>(0)?==hex(intent.scope)&&r.get::<_,String>(1)?==hex(intent.owner)
   &&r.get::<_,String>(2)?==hex(intent.fence_id)&&r.get::<_,String>(3)?==intent.group_op
   &&r.get::<_,usize>(4)?==intent.ordinal&&r.get::<_,String>(5)?==fence_action_key(intent.action)?
   &&r.get::<_,String>(6)?==fence_origin_key(intent.origin)&&r.get::<_,String>(7)?==intent.account_id
   &&r.get::<_,String>(8)?==intent.root_id&&r.get::<_,String>(9)?==intent.object_id
   &&r.get::<_,String>(10)?==intent.expected_version&&r.get::<_,String>(11)?==intent.expected_parent_id
   &&r.get::<_,String>(12)?==intent.locator&&r.get::<_,u64>(14)?==intent.issued_ms
   &&r.get::<_,u64>(15)?==intent.expires_ms,"recycle recovery material/intent identity differs");
  let state=RecycleFenceState::decode(r.get(13)?)?;
  let note:Option<String>=r.get(18)?;
  let settled:Option<String>=r.get(19)?;
  ensure!((state==RecycleFenceState::ConfirmedSettled)==settled.is_some()
   &&settled.as_ref().is_none_or(|s|cloudsync_base::ordinary_file::valid_digest(s))
   &&(state!=RecycleFenceState::ConfirmedSettled||note.is_none()),"recycle recovery state/proof invariant differs");
  // An ambiguous repeated member cannot establish which operation completed.
  ensure!(out.last().is_none_or(|f:&RecoveryFence|f.intent.ordinal!=intent.ordinal),
   "ambiguous duplicate recycle recovery member fence");
  out.push(RecoveryFence{intent,raw,b3,state,note,settled});
 }
 Ok(out)
}

fn settlement_digest(intent:&StoredFenceIntent,receipt:&HistoryGroupReceipt)->Result<String>{
 Ok(blake3::hash(&serde_json::to_vec(&(
  "CS/recycle-fence-settled/v1",intent.scope,intent.owner,intent.fence_id,receipt,
 ))?).to_hex().to_string())
}

pub(in crate::remote_history_journal) struct SettledMemberFence{row:RecoveryFence}
impl SettledMemberFence{
 pub(in crate::remote_history_journal) fn verify_receipt(&self,receipt:&HistoryGroupReceipt,prior_locator:Option<&str>)->Result<()>{
  let f=&self.row;
  ensure!(f.state==RecycleFenceState::ConfirmedSettled&&f.note.is_none()
   &&receipt.action==f.intent.action&&receipt.source_id==f.intent.object_id
   &&receipt.source_version==f.intent.expected_version&&prior_locator==Some(f.intent.locator.as_str())&&receipt.proof!=[0;32]
   &&f.settled.as_deref()==Some(settlement_digest(&f.intent,receipt)?.as_str()),
   "recycle terminal member receipt does not match exact settled fence");
  Ok(())
 }
}

/// Recheck every exact fence in the same SQLite transaction as group
/// completion, so a partially verified/foreign group never settles. Legacy
/// non-permit group operations have no recycle fence; their existing checks
/// still apply. Once a group has any permit fence it cannot fall back.
pub(in crate::remote_history_journal) fn terminal_recycle_fences(conn:&Connection,scope:[u8;32],owner:[u8;32],
 op:&str,action:HistoryGroupAction,count:usize,root:&str,origin:RecycledGroupOrigin)->Result<Option<Vec<SettledMemberFence>>>{
 if !matches!(action,HistoryGroupAction::Restore|HistoryGroupAction::PurgeRecycle){return Ok(None)}
 let rows=load_group_fences(conn,scope,owner,op)?;
 if rows.is_empty(){return Ok(None)}
 let followup:String=conn.query_row("SELECT followup_proof FROM remote_history_recycle_group WHERE scope=?1 AND owner=?2 AND op=?3",params![hex(scope),hex(owner),op],|r|r.get(0))?;
 ensure!(rows.len()==count&&rows.iter().enumerate().all(|(i,f)|f.intent.ordinal==i&&f.intent.action==action
  &&f.intent.root_id==root&&f.intent.origin==origin&&f.state==RecycleFenceState::ConfirmedSettled
  &&(action!=HistoryGroupAction::PurgeRecycle||hex(f.intent.preflight_digest)==followup)),"HOLD: recycle group lacks exact confirmed member fences");
 Ok(Some(rows.into_iter().map(|row|SettledMemberFence{row}).collect()))
}

// Managed locators are not opaque provider endpoints. Recheck their entire
// exact stored directory chain back to the enrolled CS trash root using
// durable owned directory receipts. No new directory, no external lookup.
fn managed_parent_binding(journal:&HistoryJournal,trash:&TrashRootProof,locator:&str,parent_id:&str)->Result<()>{
 use cloudsync_base::remote_recycle::RECYCLE_ROOT;
 let relative=locator.strip_prefix(RECYCLE_ROOT).and_then(|s|s.strip_prefix('/')).context("managed recycle recovery locator outside trash")?;
 let (mut parent,_)=relative.rsplit_once('/').context("managed recycle recovery parent missing")?;
 let mut current_id=parent_id.to_owned();
 for _ in 0..128{
  let (saved,found,next):(String,String,String)=journal.conn.query_row(
   "SELECT relative,directory_id,parent_id FROM remote_recycle_directory WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND phase=2",
   params![hex(journal.scope),hex(journal.owner),parent.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  ensure!(saved==parent&&found==current_id,"managed recycle recovery parent identity differs");
  journal.require_trash_directory(trash,parent,&found,&next)?;
  if let Some((prev,_))=parent.rsplit_once('/'){parent=prev;current_id=next;}
  else{ensure!(next==trash.trash_folder_id,"managed recycle recovery trash root parent differs");return Ok(())}
 }
 anyhow::bail!("managed recycle recovery parent chain exceeds bound")
}

fn verify_positive(journal:&HistoryJournal,group:&PositiveRecycleRecoveryGroup,fence:&RecoveryFence,
 positive:&PositiveRecycleRecoveryMember)->Result<bool>{
 let f=&fence.intent;
 ensure!(f.root_id==group.authority.root_id()&&f.action==group.action&&f.origin==group.origin
  &&f.object_id==positive.object_id&&f.expected_version==positive.object_version
  &&f.locator==positive.locator&&positive.receipt.action==f.action
  &&positive.receipt.source_id==f.object_id&&positive.receipt.source_version==f.expected_version,
  "recycle recovery positive receipt exact group/member/predecessor differs");
 if f.action==HistoryGroupAction::PurgeRecycle{
  // The irreversible approval + selected-batch preflight digest was stored
  // in both the group follow-up and the fenced permit. Never infer approval.
  ensure!(f.preflight_digest==group.followup_proof,"recycle recovery irreversible preflight differs");
 }
 if let Some(pre)=&f.precondition{
  ensure!(positive.stored_bytes.is_none_or(|n|pre.expected_stored_bytes==Some(n)),"recycle recovery stored byte scope differs");
 }
 match group.origin{
  RecycledGroupOrigin::Managed=>{
   let member=group.plan.members.get(f.ordinal).context("recycle recovery ordinal absent")?;
   ensure!(crate::remote_recycle_transport::own_member_path(&f.group_op,member)?==f.locator,"managed recycle recovery exact locator differs");
   // Older managed helper preconditions may not have retained enough
   // directory identity evidence: never invent the missing chain.
   managed_parent_binding(journal,group.trash.as_ref().context("managed recycle recovery trash root absent")?,&f.locator,&f.expected_parent_id)?;
  }
  RecycledGroupOrigin::Native=>{
   // New rows carry and authenticate the complete leaf/descendant/parent
   // precondition in the original fence ID. Legacy rows lack that complete
   // proof: only a directly selected-root parent can be independently
   // matched to the retained exact group binding. Others stay HOLD.
   if f.precondition.is_none()&&f.expected_parent_id!=f.root_id{return Ok(false)}
  }
 }
 Ok(true)
}

fn recover_group(journal:&mut HistoryJournal,op:&str)->Result<()>{
 let tx=journal.conn.unchecked_transaction()?;
 let group=journal.positive_recycle_recovery_group(op)?;
 let rows=load_group_fences(&tx,journal.scope,journal.owner,op)?;
 let mut complete=rows.len()==group.plan.members.len();
 let mut latest_dispatched=0u64;
 for (index,fence) in rows.iter().enumerate(){
  let f=&fence.intent;
  ensure!(f.action==group.action&&f.origin==group.origin&&f.root_id==group.authority.root_id()
   &&f.ordinal<group.plan.members.len(),"recycle recovery fence is foreign to active group");
  if f.ordinal!=index{complete=false;}
  latest_dispatched=latest_dispatched.max(f.issued_ms);
  if fence.state==RecycleFenceState::ReconciledHeld||fence.note.is_some(){complete=false;continue;}
  let Some(positive)=journal.positive_recycle_recovery_member(&group,op,f.ordinal)?else{
   ensure!(fence.state!=RecycleFenceState::ConfirmedSettled,"recycle recovery settled fence has no positive receipt");
   complete=false;continue;
  };
  if !verify_positive(journal,&group,fence,&positive)?{complete=false;continue}
  let proof=settlement_digest(f,&positive.receipt)?;
  if fence.state==RecycleFenceState::ConfirmedSettled{
   ensure!(fence.settled.as_deref()==Some(proof.as_str()),"recycle recovery settled proof differs");
   continue
  }
  ensure!(fence.state==RecycleFenceState::ArmedUnknown,"recycle recovery unexpected fence phase");
  ensure!(tx.execute("UPDATE remote_recycle_mutation_fence SET state=2,settled_proof=?4
   WHERE scope=?1 AND owner=?2 AND fence_id=?3 AND state=1 AND raw=?5 AND b3=?6 AND outcome_note IS NULL AND settled_proof IS NULL",
   params![hex(journal.scope),hex(journal.owner),hex(f.fence_id),proof,&fence.raw,&fence.b3])?==1,
   "recycle recovery exact fence settlement CAS refused");
 }
 tx.commit()?;
 if complete{
  // This timestamp records the recovered *local settlement*, not a guessed
  // provider commit time. Restore/purge never inserts a recent-delete clock.
  let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis();
  let now=u64::try_from(now)?;
  ensure!(now>=latest_dispatched&&now<=i64::MAX as u64,"recycle recovery local clock regressed");
  // Existing finish transaction rechecks all exact member receipts and every
  // settled fence digest before it publishes the group terminal/logical state.
  journal.finish_group_phase(&group.authority,op,&group.plan,now,cloudsync_base::remote_history::DEFAULT_RECENT_DELETE_WINDOW_SECONDS,None)?;
  journal.settled_group_action_receipt(op,group.action)?;
 }
 Ok(())
}

/// Recovery on the actual mutable state.db open (not read-only preview or
/// non-recovery management command). Unknown or incomplete members stay
/// held. A crash after fence settlement but before group finish is recoverable
/// as well, because this indexes active groups, not just unresolved fences.
pub(in crate::remote_history_journal) fn recover_after_open(journal:&mut HistoryJournal)->Result<()>{
 if !fence_schema_present(&journal.conn)?{return Ok(())}
 let foreign:bool=journal.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_recycle_mutation_fence WHERE scope=?1 AND owner<>?2)",
  params![hex(journal.scope),hex(journal.owner)],|r|r.get(0))?;
 ensure!(!foreign,"HOLD: foreign owner recycle recovery fence");
 let groups={
  let mut stmt=journal.conn.prepare("SELECT g.op FROM remote_history_recycle_group g
    WHERE g.scope=?1 AND g.owner=?2 AND g.phase IN(3,5)
    AND EXISTS(SELECT 1 FROM remote_recycle_mutation_fence f WHERE f.scope=g.scope AND f.group_op=g.op)
    ORDER BY g.op")?;
  let rows=stmt.query_map(params![hex(journal.scope),hex(journal.owner)],|r|r.get::<_,String>(0))?;
  rows.collect::<rusqlite::Result<Vec<_>>>()?
 };
 if !groups.is_empty(){
  ensure!(journal.conn.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0))?>=2,
   "HOLD: recycle recovery requires durable SQLite");
 }
 for op in groups{recover_group(journal,&op).context("HOLD: positive recycle receipt recovery refused; retain durable evidence")?;}
 Ok(())
}
