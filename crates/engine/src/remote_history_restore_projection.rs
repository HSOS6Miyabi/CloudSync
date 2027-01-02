 //! Local materialization/index projection of an explicitly restored remote
 //! group. Same authority database, metadata only; never a payload cache.
 //! Phase 0 is remote restore armed, phase 1 positively restored remotely,
 //! phase 2 local operation armed, phase 3 actual stage identity bound,
 //! phase 4 sealed content, phase 5 final move armed, phase 6 local native
 //! receipt confirmed, phase 7 exact index projection. Unknown never replay.
 use super::*;
 use crate::remote_history_logical_identity::{LogicalIdentity,StoredMember};
 use cloudsync_base::remote_history::HistoryGroupAction;
 const MODULE:&str="remote_history_restore_projection";
 const SQL:&str="CREATE TABLE remote_history_restore_projection(scope TEXT NOT NULL,owner TEXT NOT NULL,op TEXT NOT NULL,path_guard TEXT NOT NULL,logical_id TEXT NOT NULL,plan BLOB NOT NULL,plan_b3 TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 7),sequence INTEGER,terminal TEXT,actor TEXT,stage_id TEXT,local_receipt BLOB,local_b3 TEXT,index_proof TEXT,PRIMARY KEY(scope,op),CHECK((sequence IS NULL)=(terminal IS NULL)),CHECK((local_receipt IS NULL)=(local_b3 IS NULL))) WITHOUT ROWID";
 pub(super) fn ensure_schema(conn:&mut Connection)->Result<()>{
  cloudsync_workspace_state::ensure_schema(conn,MODULE,1,|tx|{tx.execute_batch(SQL)?;tx.execute_batch("CREATE UNIQUE INDEX remote_history_restore_projection_pending ON remote_history_restore_projection(scope,path_guard) WHERE phase<7;")?;Ok(())})?;Ok(())
 }
 pub(super) fn require_settled(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<()>{
  let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
  let ddl:Option<String>=conn.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",[MODULE],|r|r.get(0)).optional()?;
  if version.is_none(){ensure!(ddl.is_none(),"restore projection orphan");return Ok(())}
  ensure!(version==Some(1)&&ddl.as_deref()==Some(SQL),"restore projection schema unknown");
  let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_restore_projection WHERE scope=?1 AND (owner<>?2 OR phase<7))",params![hex(scope),hex(owner)],|r|r.get(0))?;
  ensure!(!pending,"local restored group materialization/index projection pending");Ok(())
 }
 #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
 #[serde(deny_unknown_fields)]
 pub struct LocalRestorePlan{
  pub(crate) scope:[u8;32],pub(crate) owner:[u8;32],pub(crate) group_op:String,pub(crate) logical_id:[u8;32],
  #[doc(hidden)] pub relative:String,pub(crate) local_root_id:String,pub(crate) local_parent_id:String,pub(crate) local_work_id:String,
  #[doc(hidden)] pub bytes:u64,#[doc(hidden)] pub blake3:[u8;32],pub(crate) local_absence:[u8;32],
 }
 impl LocalRestorePlan{
  pub(crate) fn validate(&self)->Result<()>{
   ensure!(self.scope!=[0;32]&&self.owner!=[0;32]&&op_id(&self.group_op)&&self.logical_id!=[0;32]&&
    cloudsync_base::model::valid_path(&self.relative)&&!cloudsync_base::model::has_reserved_dot_segment(&self.relative)&&identity(&self.local_root_id)&&identity(&self.local_parent_id)&&identity(&self.local_work_id)&&
    self.blake3!=[0;32]&&self.local_absence!=[0;32],"local restore plan invalid");Ok(())
  }
 }
 pub(super) fn reserve(tx:&rusqlite::Transaction<'_>,plan:&LocalRestorePlan)->Result<()>{
  plan.validate()?;let(raw,b3)=canonical(plan)?;
  tx.execute("INSERT INTO remote_history_restore_projection(scope,owner,op,path_guard,logical_id,plan,plan_b3,phase) VALUES(?1,?2,?3,?4,?5,?6,?7,0)",params![hex(plan.scope),hex(plan.owner),plan.group_op,plan.relative.to_lowercase(),hex(plan.logical_id),raw,b3])?;Ok(())
 }
 pub(super) fn confirm_remote(tx:&rusqlite::Transaction<'_>,plan:&LocalRestorePlan,current:&LogicalIdentity,terminal:[u8;32])->Result<()>{
  plan.validate()?;ensure!(terminal!=[0;32]&&current.scope==plan.scope&&current.owner==plan.owner&&current.logical_id==plan.logical_id&&
   current.member.logical_relative==plan.relative&&current.member.logical_len==plan.bytes&&current.member.logical_b3==plan.blake3,"remote restore terminal member differs");
  let(raw,b3)=canonical(plan)?;
  ensure!(tx.execute("UPDATE remote_history_restore_projection SET phase=1,sequence=?6,terminal=?7 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=0 AND plan=?4 AND plan_b3=?5",params![hex(plan.scope),hex(plan.owner),plan.group_op,raw,b3,current.sequence,hex(terminal)])?==1,"remote restore projection CAS refused");Ok(())
 }
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub(crate) enum LocalRestoreActor{Hydrate,NativeRecycle}
 impl LocalRestoreActor{fn as_str(self)->&'static str{match self{Self::Hydrate=>"hydrate",Self::NativeRecycle=>"native_recycle"}}}
 #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
 #[serde(deny_unknown_fields)]
 #[doc(hidden)] pub struct LocalRestoreReceipt{
  pub(crate) native_id:String,pub(crate) generation:String,#[doc(hidden)] pub entry:cloudsync_base::model::Entry,
 }
 impl LocalRestoreReceipt{
  fn validate(&self,plan:&LocalRestorePlan)->Result<()>{
   ensure!(identity(&self.native_id)&&identity(&self.generation)&&self.entry.kind=="file"&&self.entry.valid()&&self.entry.size==plan.bytes&&self.entry.hash==hex(plan.blake3)&&!self.entry.file_key.is_empty(),"actual local restored receipt differs");Ok(())
  }
 }
 pub struct ConfirmedRestoreProjection{
  plan:LocalRestorePlan,current:LogicalIdentity,terminal:[u8;32],phase:i64,actor:Option<String>,stage_id:Option<String>,local:Option<LocalRestoreReceipt>,
 }
 impl ConfirmedRestoreProjection{
  #[doc(hidden)] pub fn plan(&self)->&LocalRestorePlan{&self.plan}
  #[doc(hidden)] pub fn current(&self)->&LogicalIdentity{&self.current}
  #[doc(hidden)] pub fn terminal(&self)->[u8;32]{self.terminal}
  #[doc(hidden)] pub fn phase(&self)->i64{self.phase}
  #[doc(hidden)] pub fn actor(&self)->Option<&str>{self.actor.as_deref()}
  pub(crate) fn stage_id(&self)->Option<&str>{self.stage_id.as_deref()}
  pub(crate) fn local(&self)->Option<&LocalRestoreReceipt>{self.local.as_ref()}
 }
 /// Positive local/index terminal proof; not constructible by the UI.
pub struct SettledLocalRestoreProjection{scope:[u8;32],owner:[u8;32],op:String,terminal:[u8;32],index_proof:[u8;32]}
impl SettledLocalRestoreProjection{
 #[doc(hidden)] pub fn bind_owner_receipt(&self,remote:&cloudsync_base::remote_recycle::SettledGroupActionReceipt,aggregate:&str)->Result<String>{
  ensure!(remote.scope==self.scope&&remote.owner==self.owner&&remote.group_op==self.op&&remote.proof==self.terminal
   &&remote.action==HistoryGroupAction::Restore&&self.index_proof!=[0;32]&&blake3::Hash::from_hex(aggregate).is_ok(),"local/remote restore owner receipt differs");
  Ok(blake3::hash(&serde_json::to_vec(&("CS/complete-local-and-remote-restore/v1",aggregate,self.scope,self.owner,&self.op,self.terminal,self.index_proof))?).to_hex().to_string())
 }
}
pub(crate) struct ArmedLocalRestore{plan:LocalRestorePlan,terminal:[u8;32],actor:LocalRestoreActor}
 impl ArmedLocalRestore{
  #[doc(hidden)] pub fn plan(&self)->&LocalRestorePlan{&self.plan}
  #[doc(hidden)] pub fn actor(&self)->LocalRestoreActor{self.actor}
 }
 impl HistoryJournal{
  #[doc(hidden)] pub fn local_restore_intent_exists(&self,op:&str)->Result<bool>{
   ensure!(op_id(op),"local restore operation ID invalid");
   let owner:Option<String>=self.conn.query_row("SELECT owner FROM remote_history_restore_projection WHERE scope=?1 AND op=?2",params![hex(self.scope),op],|r|r.get(0)).optional()?;
   ensure!(owner.as_ref().is_none_or(|v|v==&hex(self.owner)),"local restore intent owner differs");Ok(owner.is_some())
  }
  #[doc(hidden)] pub fn pending_local_restore_paths(&self,limit:usize)->Result<Vec<String>>{
   ensure!((1..=256).contains(&limit),"restore projection query limit");
   let mut q=self.conn.prepare("SELECT owner,path_guard,op,plan,plan_b3,phase FROM remote_history_restore_projection WHERE scope=?1 AND phase<7 ORDER BY path_guard LIMIT ?2")?;
   let rows=q.query_map(params![hex(self.scope),limit],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?)))?;
   let mut out=Vec::new();for row in rows{let(owner,path,op,raw,b3,phase)=row?;let p:LocalRestorePlan=decode(&raw,&b3)?;p.validate()?;
    ensure!(owner==hex(self.owner)&&p.scope==self.scope&&p.owner==self.owner&&p.group_op==op&&p.relative.to_lowercase()==path&&phase>0,"remote restore not positively settled; HOLD");
    out.push(p.relative);
   }Ok(out)
  }
  #[doc(hidden)] pub fn confirmed_local_restore(&self,relative:&str)->Result<Option<ConfirmedRestoreProjection>>{
   let row:Option<(String,String,Vec<u8>,String,i64,Option<u64>,Option<String>,Option<String>,Option<String>,Option<Vec<u8>>,Option<String>)>=self.conn.query_row(
    "SELECT owner,op,plan,plan_b3,phase,sequence,terminal,actor,stage_id,local_receipt,local_b3 FROM remote_history_restore_projection WHERE scope=?1 AND path_guard=?2 AND phase<7",
    params![hex(self.scope),relative.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?))).optional()?;
   let Some((owner,op,raw,b3,phase,sequence,terminal,actor,stage_id,local,local_b3))=row else{return Ok(None)};
   let p:LocalRestorePlan=decode(&raw,&b3)?;p.validate()?;
   ensure!(owner==hex(self.owner)&&p.scope==self.scope&&p.owner==self.owner&&p.group_op==op&&p.relative==relative&&phase>0,"pending local restore subject differs");
   let terminal=*blake3::Hash::from_hex(terminal.context("remote restore proof absent")?)?.as_bytes();
   let group=self.settled_group_action_receipt(&op,HistoryGroupAction::Restore)?;
   ensure!(group.proof==terminal&&group.scope==self.scope&&group.owner==self.owner,"restore terminal group proof differs");
   let(_,current)=crate::remote_history_logical_identity::require_settled_restore(&self.conn,self.scope,self.owner,p.logical_id,sequence.context("remote restored identity sequence absent")?,terminal)?;
   ensure!(current.member.logical_relative==p.relative&&current.member.logical_len==p.bytes&&current.member.logical_b3==p.blake3&&matches!(&current.member.stored,StoredMember::Ordinary{..}),"remote restored membership differs");
   let local=match(local,local_b3){(Some(r),Some(b))=>{let v:LocalRestoreReceipt=decode(&r,&b)?;v.validate(&p)?;Some(v)},(None,None)=>None,_=>anyhow::bail!("local restore receipt partial")};
   ensure!((phase>=2)==actor.is_some()&&(phase>=3)==stage_id.is_some()&&(phase>=6)==local.is_some(),"local restore phase evidence differs");
   Ok(Some(ConfirmedRestoreProjection{plan:p,current,terminal,phase,actor,stage_id,local}))
  }
  pub(crate) fn arm_local_restore(&mut self,ticket:&ConfirmedRestoreProjection,actor:LocalRestoreActor)->Result<ArmedLocalRestore>{
   ensure!(ticket.phase==1&&ticket.plan.scope==self.scope&&ticket.plan.owner==self.owner,"local restore arm subject differs");
   ensure!(self.conn.execute("UPDATE remote_history_restore_projection SET phase=2,actor=?4 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=1 AND terminal=?5",params![hex(self.scope),hex(self.owner),ticket.plan.group_op,actor.as_str(),hex(ticket.terminal)])?==1,"local restore arm CAS refused");
   Ok(ArmedLocalRestore{plan:ticket.plan.clone(),terminal:ticket.terminal,actor})
  }
  pub(crate) fn bind_local_restore_stage(&mut self,ticket:&ArmedLocalRestore,native_id:&str)->Result<()>{
   ensure!(ticket.plan.scope==self.scope&&ticket.plan.owner==self.owner&&identity(native_id),"local restore stage subject differs");
   ensure!(self.conn.execute("UPDATE remote_history_restore_projection SET phase=3,stage_id=?4 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=2 AND terminal=?5 AND actor=?6",params![hex(self.scope),hex(self.owner),ticket.plan.group_op,native_id,hex(ticket.terminal),ticket.actor.as_str()])?==1,"local restore stage bind CAS refused");Ok(())
  }
  pub(crate) fn seal_local_restore_stage(&mut self,ticket:&ConfirmedRestoreProjection,actual_id:&str,actual_bytes:u64,actual_b3:[u8;32])->Result<()>{
   ensure!(ticket.phase==3&&ticket.plan.scope==self.scope&&ticket.plan.owner==self.owner&&ticket.stage_id()==Some(actual_id)&&actual_bytes==ticket.plan.bytes&&actual_b3==ticket.plan.blake3,"local restore seal differs");
   ensure!(self.conn.execute("UPDATE remote_history_restore_projection SET phase=4 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=3 AND terminal=?4 AND stage_id=?5",params![hex(self.scope),hex(self.owner),ticket.plan.group_op,hex(ticket.terminal),actual_id])?==1,"local restore seal CAS refused");Ok(())
  }
  pub(crate) fn arm_local_restore_publish(&mut self,ticket:&ConfirmedRestoreProjection)->Result<()>{
   ensure!(ticket.phase==4&&ticket.plan.scope==self.scope&&ticket.plan.owner==self.owner,"local restore publish subject differs");
   ensure!(self.conn.execute("UPDATE remote_history_restore_projection SET phase=5 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=4 AND terminal=?4",params![hex(self.scope),hex(self.owner),ticket.plan.group_op,hex(ticket.terminal)])?==1,"local restore publish CAS refused");Ok(())
  }
  pub(crate) fn confirm_local_restore(&mut self,ticket:&ConfirmedRestoreProjection,receipt:&LocalRestoreReceipt)->Result<()>{
   ensure!(ticket.phase==5&&ticket.plan.scope==self.scope&&ticket.plan.owner==self.owner&&ticket.stage_id()==Some(receipt.native_id.as_str()),"local restored final native identity differs");receipt.validate(&ticket.plan)?;
   let(raw,b3)=canonical(receipt)?;
   ensure!(self.conn.execute("UPDATE remote_history_restore_projection SET phase=6,local_receipt=?4,local_b3=?5 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=5 AND terminal=?6 AND stage_id=?7",params![hex(self.scope),hex(self.owner),ticket.plan.group_op,raw,b3,hex(ticket.terminal),receipt.native_id])?==1,"local restore confirmation CAS refused");Ok(())
  }
  #[doc(hidden)] pub fn settle_local_restore_projection(&mut self,ticket:&ConfirmedRestoreProjection,index_proof:[u8;32])->Result<SettledLocalRestoreProjection>{
   ensure!(ticket.phase==6&&ticket.plan.scope==self.scope&&ticket.plan.owner==self.owner&&index_proof!=[0;32],"local restored index projection differs");
   let current=self.confirmed_local_restore(&ticket.plan.relative)?.context("local restore projection absent")?;
   ensure!(current.phase==6&&current.terminal==ticket.terminal&&current.current==ticket.current&&current.local==ticket.local,"local restore projection receipt changed");
   ensure!(self.conn.execute("UPDATE remote_history_restore_projection SET phase=7,index_proof=?4 WHERE scope=?1 AND owner=?2 AND op=?3 AND phase=6 AND terminal=?5",params![hex(self.scope),hex(self.owner),ticket.plan.group_op,hex(index_proof),hex(ticket.terminal)])?==1,"local restore index CAS refused");Ok(SettledLocalRestoreProjection{scope:self.scope,owner:self.owner,op:ticket.plan.group_op.clone(),terminal:ticket.terminal,index_proof})
  }
 }
#[cfg(windows)]
#[path="remote_history_restore_local.rs"]
#[doc(hidden)] pub mod local;
