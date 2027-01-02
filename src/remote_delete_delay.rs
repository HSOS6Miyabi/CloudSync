//! Independent per-path predispatch deletion delay in the authoritative
//! workspace state.db. It extends existing reconciliation scheduling: watcher
//! hints are not deletion authority, no global wait or per-file sleep.
//! Only actual absence and matching remote predecessor qualify dispatch.
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,Transaction,TransactionBehavior,OptionalExtension,params};
use serde::{Serialize,Deserialize};
use cloudsync_base::remote_recycle::recycle_delete_delay_ms;
const MODULE:&str="remote_delete_delay";
fn h(v:[u8;32])->String{blake3::Hash::from_bytes(v).to_hex().to_string()}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingDeleteIntent{
 pub logical_id:[u8;32],pub relative:String,pub expected_remote_id:String,pub expected_remote_version:String,
 pub baseline_proof:[u8;32],
}
impl PendingDeleteIntent{
 fn validate(&self)->Result<()>{
  ensure!(self.logical_id!=[0;32]&&self.baseline_proof!=[0;32]&&wps365_sdk::model::valid_path(&self.relative)&&!wps365_sdk::model::has_reserved_dot_segment(&self.relative)
   &&[&self.expected_remote_id,&self.expected_remote_version].iter().all(|v|!v.is_empty()&&v.len()<=2048&&!v.chars().any(char::is_control)),
   "delayed delete requires exact live predecessor");Ok(())
 }
 fn wire(&self)->Result<(Vec<u8>,String)>{self.validate()?;let raw=serde_json::to_vec(self)?;ensure!(raw.len()<=65536,"delay intent bound");let digest=blake3::hash(&raw).to_hex().to_string();Ok((raw,digest))}
}
fn decode(raw:&[u8],digest:&str)->Result<PendingDeleteIntent>{
 ensure!(raw.len()<=65536&&blake3::hash(raw).to_hex().as_str()==digest,"delay intent digest");
 let v:PendingDeleteIntent=serde_json::from_slice(raw)?;ensure!(v.wire()?.0==raw,"delay intent not canonical");Ok(v)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum DelayObservation{Waiting{due_ms:u64},DueNeedsLiveRecheck,AlreadyDispatchArmed,AlreadyConfirmed}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Reappeared{NoPending,CancelledBeforeDispatchReplaceSameLogical,PendingDispatchHold,ConfirmedDeletionNewOrRecentLogical}
/// Opaque single issue token. Once armed, caller invokes existing ordinary
/// recycle/permanent-delete group route, never a duplicate physical delete.
pub(crate) struct ArmedDelayedDelete{scope:[u8;32],owner:[u8;32],intent:PendingDeleteIntent,dispatch_proof:String}
impl ArmedDelayedDelete{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn intent(&self)->&PendingDeleteIntent{&self.intent}
 pub(crate) fn dispatch_proof(&self)->&str{&self.dispatch_proof}
}
/// Positive durable group completion awaiting index projection. Not a
/// dispatch ticket; the linked group journal must verify exact terminal state.
pub(crate) struct ConfirmedGroupProjection{scope:[u8;32],owner:[u8;32],intent:PendingDeleteIntent,op:String,dispatch:String,proof:[u8;32]}
impl ConfirmedGroupProjection{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn intent(&self)->&PendingDeleteIntent{&self.intent}
 pub(crate) fn op(&self)->&str{&self.op}
 pub(crate) fn dispatch(&self)->&str{&self.dispatch}
 pub(crate) fn proof(&self)->[u8;32]{self.proof}
}
pub(crate) struct RemoteDeleteDelay{conn:Connection,scope:[u8;32],owner:[u8;32]}
impl RemoteDeleteDelay{
 pub(crate) fn open_for_settled_command(conn:Connection,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32],"delete delay owner scope absent");
  let present:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module=?1 AND version=1)",[MODULE],|r|r.get(0))?;
  ensure!(present,"active delay command schema absent");Ok(Self{conn,scope,owner})
 }
 pub(crate) fn open(mut conn:Connection,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32],"delete delay owner scope missing");
  cloudsync_workspace_state::ensure_schema(&mut conn,MODULE,1,|tx|{
   tx.execute_batch("CREATE TABLE remote_delete_delay_clock(scope TEXT PRIMARY KEY,owner TEXT NOT NULL,last_ms INTEGER NOT NULL,delay_seconds INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TABLE remote_delete_delay(scope TEXT NOT NULL,owner TEXT NOT NULL,path_guard TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,
      first_missing_ms INTEGER NOT NULL,due_ms INTEGER NOT NULL,initial_absence_proof TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2),dispatch_proof TEXT,final_proof TEXT,group_op TEXT,
      PRIMARY KEY(scope,path_guard),CHECK(due_ms>=first_missing_ms),CHECK((phase>=1)=(dispatch_proof IS NOT NULL)),CHECK((phase=2)=(final_proof IS NOT NULL))
    ) WITHOUT ROWID;CREATE INDEX remote_delete_delay_due ON remote_delete_delay(scope,owner,phase,due_ms,path_guard);")?;Ok(())
  })?;Ok(Self{conn,scope,owner})
 }
 fn clock(tx:&Transaction<'_>,scope:&str,owner:&str,now:u64,delay_seconds:u32)->Result<u64>{
  let delay=recycle_delete_delay_ms(delay_seconds)?;
  ensure!(now.checked_add(delay).is_some_and(|x|x<=i64::MAX as u64),"delete delay clock range");
  let prior:Option<(String,u64,u32)>=tx.query_row("SELECT owner,last_ms,delay_seconds FROM remote_delete_delay_clock WHERE scope=?1",[scope],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
  if let Some((old,last,_prev))=prior{
   ensure!(old==owner&&now>=last,"delete delay clock or owner changed; HOLD");
   // Existing scheduled absolute due timestamps stay frozen. Changing user
   // config applies only to newly observed absent paths, never accelerates
   // an already scheduled irreversible operation.
  }
  tx.execute("INSERT INTO remote_delete_delay_clock VALUES(?1,?2,?3,?4) ON CONFLICT(scope) DO UPDATE SET last_ms=excluded.last_ms,delay_seconds=excluded.delay_seconds",params![scope,owner,now,delay_seconds])?;
  Ok(delay)
 }
 /// Actual current reconciliation saw this path absent and exact old remote
 /// baseline still live. The initial absence begins the durable timer. A
 /// repeated scan for the same intent does NOT reset or extend its timer.
 pub(crate) fn observe_missing(&mut self,intent:&PendingDeleteIntent,now:u64,delay_seconds:u32,actual_missing_proof:[u8;32])->Result<DelayObservation>{
  ensure!(actual_missing_proof!=[0;32],"actual local absence missing");
  let(raw,b3)=intent.wire()?;let scope=h(self.scope);let owner=h(self.owner);let guard=intent.relative.to_lowercase();
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let delay=Self::clock(&tx,&scope,&owner,now,delay_seconds)?;
  let row:Option<(String,Vec<u8>,String,u64,i64)>=tx.query_row("SELECT owner,raw,b3,due_ms,phase FROM remote_delete_delay WHERE scope=?1 AND path_guard=?2",params![scope,guard],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
  let(due,phase)=if let Some((row_owner,body,digest,due,phase))=row{
   ensure!(row_owner==owner&&body==raw&&digest==b3,"pending delete owner/path predecessor changed");
   (due,phase)
  }else{
   let due=now+delay;
   tx.execute("INSERT INTO remote_delete_delay(scope,owner,path_guard,raw,b3,first_missing_ms,due_ms,initial_absence_proof,phase) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0)",params![scope,owner,guard,raw,b3,now,due,h(actual_missing_proof)])?;
   (due,0)
  };
  tx.commit()?;Ok(match phase{0 if now<due=>DelayObservation::Waiting{due_ms:due},0=>DelayObservation::DueNeedsLiveRecheck,1=>DelayObservation::AlreadyDispatchArmed,2=>DelayObservation::AlreadyConfirmed,_=>anyhow::bail!("invalid delayed delete phase")})
 }
 /// Bounded indexed scheduler query: wake at next due, or existing watcher /
 /// interval earlier. Not a dispatch grant. Other paths continue normally.
 pub(crate) fn due_paths(&mut self,now:u64,delay_seconds:u32,limit:usize)->Result<Vec<PendingDeleteIntent>>{
  ensure!((1..=256).contains(&limit),"delete delay query limit");
  let scope=h(self.scope);let owner=h(self.owner);let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  Self::clock(&tx,&scope,&owner,now,delay_seconds)?;
  let due={let mut stmt=tx.prepare("SELECT raw,b3 FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND phase=0 AND due_ms<=?3 ORDER BY due_ms,path_guard LIMIT ?4")?;
   let rows=stmt.query_map(params![scope,owner,now,limit],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,String>(1)?)))?;
   let mut out=Vec::new();for row in rows{let(raw,b3)=row?;out.push(decode(&raw,&b3)?);}out};
  tx.commit()?;Ok(due)
 }
 pub(crate) fn next_due(&self)->Result<Option<u64>>{
  Ok(self.conn.query_row("SELECT min(due_ms) FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND phase=0",params![h(self.scope),h(self.owner)],|r|r.get(0))?)
 }
 /// Same path actually exists again before dispatch: cancel only waiting row,
 /// retain old logical predecessor for Replace. Never cancel an armed unknown.
 pub(crate) fn observe_reappeared(&mut self,intent:&PendingDeleteIntent,actual_present_proof:[u8;32])->Result<Reappeared>{
  ensure!(actual_present_proof!=[0;32],"actual local reappearance proof absent");
  let(raw,b3)=intent.wire()?;let scope=h(self.scope);let owner=h(self.owner);let guard=intent.relative.to_lowercase();
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let row:Option<(String,Vec<u8>,String,i64)>=tx.query_row("SELECT owner,raw,b3,phase FROM remote_delete_delay WHERE scope=?1 AND path_guard=?2",params![scope,guard],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?;
  let result=match row{None=>Reappeared::NoPending,Some((o,r,b,phase))=>{
   ensure!(o==owner&&r==raw&&b==b3,"delayed delete predecessor changed");
   match phase{0=>{ensure!(tx.execute("DELETE FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND phase=0",params![scope,owner,guard,raw,b3])?==1,"delete delay cancel CAS refused");Reappeared::CancelledBeforeDispatchReplaceSameLogical},
    1=>Reappeared::PendingDispatchHold,2=>Reappeared::ConfirmedDeletionNewOrRecentLogical,_=>anyhow::bail!("delete delay phase invalid")}
  }};
  tx.commit()?;Ok(result)
 }
 /// Recheck actual local absence at dispatch boundary AND exact remote live
 /// predecessor. Do not arm from watcher hints, stale absence or due query.
 pub(crate) fn arm_due(&mut self,intent:&PendingDeleteIntent,now:u64,delay_seconds:u32,live_absence:[u8;32],live_remote_predecessor:[u8;32])->Result<ArmedDelayedDelete>{
  ensure!(live_absence!=[0;32]&&live_remote_predecessor!=[0;32],"delayed delete dispatch proofs absent");
  let(raw,b3)=intent.wire()?;let scope=h(self.scope);let owner=h(self.owner);let guard=intent.relative.to_lowercase();
  let dispatch=blake3::hash(&serde_json::to_vec(&("CS/delete-delay-dispatch/v1",&intent,live_absence,live_remote_predecessor,now))?).to_hex().to_string();
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;Self::clock(&tx,&scope,&owner,now,delay_seconds)?;
  ensure!(tx.execute("UPDATE remote_delete_delay SET phase=1,dispatch_proof=?6 WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND phase=0 AND due_ms<=?7",params![scope,owner,guard,raw,b3,dispatch,now])?==1,"delayed delete dispatch CAS refused");
  tx.commit()?;Ok(ArmedDelayedDelete{scope:self.scope,owner:self.owner,intent:intent.clone(),dispatch_proof:dispatch})
 }
 /// Actual existing remote delete/recycle/group completion receipt, never
 /// transport status alone. Unknown remains armed and blocks replay.
 pub(crate) fn confirm_dispatch(&mut self,intent:&PendingDeleteIntent,actual_receipt:[u8;32])->Result<()>{
  ensure!(actual_receipt!=[0;32],"delayed delete actual receipt missing");
  let(raw,b3)=intent.wire()?;
  ensure!(self.conn.execute("UPDATE remote_delete_delay SET phase=2,final_proof=?6 WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND phase=1 AND group_op IS NULL",params![h(self.scope),h(self.owner),intent.relative.to_lowercase(),raw,b3,h(actual_receipt)])?==1,"delete delay completion CAS refused");Ok(())
 }
 /// Indexed read for restart/reappearance, including when the index row
 /// is already absent. Phase 0/1 are explicitly not terminal receipts.
 /// Indexed bounded recovery census. The existing due index is keyed
 /// by scope/owner/phase/due/path; no whole-workspace scan or per-file poll.
 /// Return original spelling, not the normalized guard. Any malformed or
 /// unlinked confirmed record is HOLD, not an empty list.
 pub(crate) fn pending_group_projection_paths(&self,limit:usize)->Result<Vec<String>>{
  ensure!((1..=256).contains(&limit),"confirmed delete projection query limit");
  let mut stmt=self.conn.prepare("SELECT path_guard,raw,b3,group_op,dispatch_proof,final_proof FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND phase=2 ORDER BY due_ms,path_guard LIMIT ?3")?;
  let rows=stmt.query_map(params![h(self.scope),h(self.owner),limit],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<String>>(5)?)))?;
  let mut out=Vec::new();
  for row in rows{let(guard,raw,b3,op,dispatch,proof)=row?;
   let intent=decode(&raw,&b3)?;
   ensure!(intent.relative.to_lowercase()==guard&&op.is_some_and(|o|o.len()==32&&o.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')))&&dispatch.is_some_and(|x|blake3::Hash::from_hex(x).is_ok())&&proof.is_some_and(|x|blake3::Hash::from_hex(x).is_ok()),"confirmed delay projection evidence malformed");
   out.push(intent.relative);
  }
  Ok(out)
 }
 /// Active owner invokes only after exhausting bounded confirmed projection
 /// recovery. Unarmed waiting rows keep their frozen due time; all unknown
 /// armed/confirmed rows, incomplete group/history and legacy schema HOLD.
 /// This never licenses provider dispatch or policy change by itself.
 pub(crate) fn require_first_new_path(&self,relative:&str)->Result<()>{
  ensure!(wps365_sdk::model::valid_path(relative)&&!wps365_sdk::model::has_reserved_dot_segment(relative),"new logical path invalid");
  let exists:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_delete_delay WHERE scope=?1 AND path_guard=?2)",params![h(self.scope),relative.to_lowercase()],|r|r.get(0))?;
  ensure!(!exists,"prior delayed deletion needs exact terminal/reattachment route");Ok(())
 }
 pub(crate) fn require_runtime_management_settled(&self)->Result<()>{
  require_remote_management_policy_transition_settled(&self.conn,self.scope,self.owner,true)
 }
 pub(crate) fn confirmed_group_projection(&self,relative:&str)->Result<Option<ConfirmedGroupProjection>>{
  let row:Option<(String,Vec<u8>,String,i64,Option<String>,Option<String>,Option<String>)>=self.conn.query_row("SELECT owner,raw,b3,phase,group_op,dispatch_proof,final_proof FROM remote_delete_delay WHERE scope=?1 AND path_guard=?2",params![h(self.scope),relative.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
  let Some((owner,raw,b3,phase,op,dispatch,proof))=row else{return Ok(None)};
  let intent=decode(&raw,&b3)?;ensure!(owner==h(self.owner)&&intent.relative==relative,"delay projection scope/path differs");
  ensure!(phase==2,"delay projection not confirmed; HOLD");
  let op=op.context("confirmed delete has no linked group")?;let dispatch=dispatch.context("delay dispatch proof absent")?;
  let proof=*blake3::Hash::from_hex(proof.context("delay terminal proof absent")?)?.as_bytes();
  ensure!(proof!=[0;32]&&dispatch.len()==64,"delay projection proof invalid");
  Ok(Some(ConfirmedGroupProjection{scope:self.scope,owner:self.owner,intent,op,dispatch,proof}))
 }
 pub(crate) fn settle_projected_group(&mut self,ticket:&ConfirmedGroupProjection,index_projection_proof:[u8;32])->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner&&index_projection_proof!=[0;32],"delete projection owner/proof differs");
  let(raw,b3)=ticket.intent.wire()?;
  ensure!(self.conn.execute("DELETE FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND phase=2 AND final_proof=?6 AND group_op=?7 AND dispatch_proof=?8",params![h(self.scope),h(self.owner),ticket.intent.relative.to_lowercase(),raw,b3,h(ticket.proof),ticket.op,ticket.dispatch])?==1,"linked delete projection CAS refused");Ok(())
 }
 /// Once the actual owner projected its existing confirmed deletion into
 /// the baseline, remove ONLY this confirmed delay record. Durable group
 /// receipts/remote trash are separate and retained.
 pub(crate) fn settle_projected(&mut self,intent:&PendingDeleteIntent,actual_receipt:[u8;32],index_projection_proof:[u8;32])->Result<()>{
  ensure!(actual_receipt!=[0;32]&&index_projection_proof!=[0;32],"delete delay projection missing");
  let(raw,b3)=intent.wire()?;
  ensure!(self.conn.execute("DELETE FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND phase=2 AND final_proof=?6 AND group_op IS NULL",params![h(self.scope),h(self.owner),intent.relative.to_lowercase(),raw,b3,h(actual_receipt)])?==1,"delete delay projection CAS refused");Ok(())
 }
}

/// Shared owner policy CAS guard. Noncreating and same state.db. Only a
/// delay-value edit can keep phase 0 rows, whose due times are immutable.
/// Armed/confirmed-but-not-projected rows or owner drift block all edits.
pub(crate) fn require_delay_policy_transition_settled(conn:&Connection,scope:[u8;32],owner:[u8;32],allow_unarmed_waiting:bool)->Result<()>{
 ensure!(scope!=[0;32]&&owner!=[0;32],"delete delay policy scope missing");
 let module:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
 match module{
  None=>{let orphan:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name GLOB 'remote_delete_delay*')",[],|r|r.get(0))?;ensure!(!orphan,"delete delay schema orphan");}
  Some(1)=>{let scope=h(scope);let owner=h(owner);
   let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_delete_delay_clock WHERE scope=?1 AND owner<>?2) OR EXISTS(SELECT 1 FROM remote_delete_delay WHERE scope=?1 AND (owner<>?2 OR phase>=1 OR ?3=0))",params![scope,owner,allow_unarmed_waiting],|r|r.get(0))?;
   ensure!(!pending,"delete delay operation unresolved; policy transition HOLD");
  }
  Some(_)=>anyhow::bail!("delete delay schema unknown"),
 }
 Ok(())
}
/// One common noncreating policy transition fence for history/recycle and
/// associated delayed deletes. Call within the actual owner transaction.
pub(crate) fn require_remote_management_policy_transition_settled(conn:&Connection,scope:[u8;32],owner:[u8;32],delay_only:bool)->Result<()>{
 crate::remote_history_journal::require_history_policy_transition_settled(conn,scope,owner)?;
 require_delay_policy_transition_settled(conn,scope,owner,delay_only)
}


/// Called by the existing grouped delete journal within the SAME immediate
/// transaction as its durable group reserve, prior to any remote action.
pub(crate) fn bind_armed_group(tx:&Transaction<'_>,ticket:&ArmedDelayedDelete,group_op:&str)->Result<(Vec<u8>,String,String)>{
 let(raw,b3)=ticket.intent.wire()?;let scope=h(ticket.scope);let owner=h(ticket.owner);
 ensure!(group_op.len()==32&&group_op.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&ticket.dispatch_proof.len()==64,"delayed group binding invalid");
 ensure!(tx.execute("UPDATE remote_delete_delay SET group_op=?7 WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND dispatch_proof=?6 AND phase=1 AND group_op IS NULL",params![scope,owner,ticket.intent.relative.to_lowercase(),raw,b3,ticket.dispatch_proof,group_op])?==1,"delayed group arm binding refused");
 Ok((raw,b3,ticket.dispatch_proof.clone()))
}
/// Called only when every actual group member receipt is present, atomically
/// with terminal group publication. Baseline projection can follow later.
pub(crate) fn confirm_linked_group(tx:&Transaction<'_>,scope:[u8;32],owner:[u8;32],op:&str,raw:&[u8],b3:&str,dispatch:&str,actual_group_proof:[u8;32])->Result<()>{
 let intent=decode(raw,b3)?;ensure!(actual_group_proof!=[0;32]&&dispatch.len()==64,"linked delay proof missing");
 ensure!(tx.execute("UPDATE remote_delete_delay SET phase=2,final_proof=?8 WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND raw=?4 AND b3=?5 AND dispatch_proof=?6 AND group_op=?7 AND phase=1",params![h(scope),h(owner),intent.relative.to_lowercase(),raw,b3,dispatch,op,h(actual_group_proof)])?==1,"linked group delay completion CAS refused");Ok(())
}

#[cfg(test)]
mod contract_tests{
 use super::*;
 fn intent(name:&str,id:u8)->PendingDeleteIntent{PendingDeleteIntent{logical_id:[id;32],relative:name.into(),expected_remote_id:format!("remote-{id}"),expected_remote_version:"v1".into(),baseline_proof:[7;32]}}
 /// Isolated state.db metadata fixture only. Actual provider move/delete and
 /// restart crash-injection are separate product acceptance.
 #[test]fn per_path_four_second_delay_freezes_due_and_reappears_before_arm()->Result<()>{
  let scope=[1;32];let owner=[2;32];let state=tempfile::tempdir()?;let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(state.path())?,scope,owner)?;
  let a=intent("a.txt",3);let b=intent("b.txt",4);
  assert_eq!(delay.observe_missing(&a,1000,4,[5;32])?,DelayObservation::Waiting{due_ms:5000});
  assert_eq!(delay.observe_missing(&a,1200,1,[5;32])?,DelayObservation::Waiting{due_ms:5000});
  assert_eq!(delay.observe_missing(&b,1200,1,[6;32])?,DelayObservation::Waiting{due_ms:2200});
  assert!(require_delay_policy_transition_settled(&delay.conn,scope,owner,true).is_ok());
  assert!(require_delay_policy_transition_settled(&delay.conn,scope,owner,false).is_err());
  assert!(delay.due_paths(2199,1,8)?.is_empty());assert_eq!(delay.due_paths(2200,1,8)?,vec![b.clone()]);
  assert_eq!(delay.observe_reappeared(&a,[8;32])?,Reappeared::CancelledBeforeDispatchReplaceSameLogical);
  assert!(delay.arm_due(&a,2300,1,[5;32],[9;32]).is_err());assert_eq!(delay.due_paths(2300,1,8)?,vec![b]);
  Ok(())
 }
 #[test]fn linked_group_completion_cas_preserves_unknown_and_blocks_repeat()->Result<()>{
  let scope=[1;32];let owner=[2;32];let state=tempfile::tempdir()?;let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(state.path())?,scope,owner)?;
  let a=intent("file.txt",3);delay.observe_missing(&a,1000,4,[5;32])?;
  let ticket=delay.arm_due(&a,5000,4,[5;32],[6;32])?;
  let op="a".repeat(32);
  assert_eq!(delay.observe_reappeared(&a,[9;32])?,Reappeared::PendingDispatchHold);
  assert!(delay.arm_due(&a,5001,4,[5;32],[6;32]).is_err());
  assert!(require_delay_policy_transition_settled(&delay.conn,scope,owner,true).is_err());
  {let tx=delay.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;bind_armed_group(&tx,&ticket,&op)?;tx.rollback()?;}
  let(raw,b3,dispatch)={let tx=delay.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;let binding=bind_armed_group(&tx,&ticket,&op)?;tx.commit()?;binding};
  assert!(delay.confirm_dispatch(&a,[8;32]).is_err());
  {let tx=delay.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;assert!(bind_armed_group(&tx,&ticket,&"b".repeat(32)).is_err());tx.rollback()?;}
  let proof=[9;32];
  {let tx=delay.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;confirm_linked_group(&tx,scope,owner,&op,&raw,&b3,&dispatch,proof)?;tx.rollback()?;}
  assert_eq!(delay.observe_reappeared(&a,[9;32])?,Reappeared::PendingDispatchHold);
  {let tx=delay.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;confirm_linked_group(&tx,scope,owner,&op,&raw,&b3,&dispatch,proof)?;tx.commit()?;}
  assert_eq!(delay.observe_reappeared(&a,[9;32])?,Reappeared::ConfirmedDeletionNewOrRecentLogical);
  assert!(require_delay_policy_transition_settled(&delay.conn,scope,owner,true).is_err());
  assert!(delay.settle_projected(&a,[8;32],[7;32]).is_err());
  assert!(delay.settle_projected(&a,proof,[7;32]).is_err(),"linked group must not use generic projection");
  assert_eq!(delay.pending_group_projection_paths(1)?,vec![a.relative.clone()]);
  assert!(delay.pending_group_projection_paths(0).is_err());
  assert!(delay.require_runtime_management_settled().is_err());
  let projection=delay.confirmed_group_projection(&a.relative)?.context("confirmed projection fixture")?;
  assert_eq!(projection.intent(),&a);assert_eq!(projection.op(),op);assert_eq!(projection.proof(),proof);
  // Isolated delay SQL link fixture, not a real group/native receipt.
  // Product callers must separately verify the actual group journal.
  delay.settle_projected_group(&projection,[7;32])?;
  assert!(delay.pending_group_projection_paths(1)?.is_empty());
  assert!(delay.require_runtime_management_settled().is_ok());
  assert!(require_delay_policy_transition_settled(&delay.conn,scope,owner,false).is_ok());Ok(())
 }
}
