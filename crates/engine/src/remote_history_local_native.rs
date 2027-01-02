 //! Optional native local observation for OS recycle reuse. Never scan live
 //! files merely to populate this index. It is not local deletion authority:
 //! durable actual positive content/generation proof plus true first absence
 //! bounds the OS lookup; absent/mismatched evidence permits normal hydrate.
 use super::*;
 use crate::remote_history_logical_identity::{LogicalIdentity,IdentityState,StoredMember};
 const MODULE:&str="remote_history_local_native";
 pub(super) fn ensure_schema(conn:&mut Connection)->Result<()>{
  cloudsync_workspace_state::ensure_schema(conn,MODULE,1,|tx|{
   tx.execute_batch("CREATE TABLE remote_history_local_native(scope TEXT NOT NULL,owner TEXT NOT NULL,logical_id TEXT NOT NULL,sequence INTEGER NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,group_op TEXT,first_missing_ms INTEGER,group_proof TEXT,PRIMARY KEY(scope,logical_id,sequence),UNIQUE(scope,group_op),CHECK((group_op IS NULL)=(first_missing_ms IS NULL)),CHECK((group_op IS NULL)=(group_proof IS NULL))) WITHOUT ROWID;")?;Ok(())})?;Ok(())
 }
 #[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
 #[serde(deny_unknown_fields)]
 struct NativeLocalObservation{
  scope:[u8;32],owner:[u8;32],logical_id:[u8;32],sequence:u64,relative:String,
  native_id:String,source_generation:String,logical_bytes:u64,logical_b3:[u8;32],observed_ms:u64,
 }
 fn full_id(id:&str)->bool{
  id.len()==49&&id.as_bytes()[16]==b':'&&id.bytes().enumerate().all(|(i,b)|i==16||b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&&id[..16]!="0000000000000000"&&&id[17..]!="00000000000000000000000000000000"
 }
 impl NativeLocalObservation{
  fn validate(&self)->Result<()>{
   ensure!(self.scope!=[0;32]&&self.owner!=[0;32]&&self.logical_id!=[0;32]&&self.sequence>0&&cloudsync_base::model::valid_path(&self.relative)&&!cloudsync_base::model::has_reserved_dot_segment(&self.relative)
    &&full_id(&self.native_id)&&identity(&self.source_generation)&&self.logical_b3!=[0;32]&&self.observed_ms>0,"local native observation incomplete");Ok(())
  }
  fn bind(&self,prior:&LogicalIdentity)->Result<()>{
   self.validate()?;
   ensure!(self.scope==prior.scope&&self.owner==prior.owner&&self.logical_id==prior.logical_id&&self.relative==prior.member.logical_relative
    &&self.sequence==prior.sequence&&self.logical_bytes==prior.member.logical_len&&self.logical_b3==prior.member.logical_b3,"local native observation does not bind logical version");Ok(())
  }
 }
 impl HistoryJournal{
  /// Only call immediately following the actual positive source content and
  /// generation fence already required by a committed upload. Cached native ID
  /// is read from that same guard, never a separate open or scanner visit.
  #[cfg(windows)]
  #[doc(hidden)] pub fn record_local_positive_upload(&self,current:&LogicalIdentity,source:&cloudsync_base::upload_source::StableUploadSource,
   actual_generation:&str,observed_ms:u64)->Result<()>{
   let Some(native_id)=source.cached_ordinary_native_id() else{return Ok(())};
   ensure!(source.len()==current.member.logical_len&&current.scope==self.scope&&current.owner==self.owner&&current.state==IdentityState::Live,"actual local upload receipt subject differs");
   let StoredMember::Ordinary{object_id,object_version,stored_bytes,..}=&current.member.stored else{return Ok(())};
   ensure!(crate::remote_history_logical_identity::require_ordinary_version(&self.conn,self.scope,self.owner,current.logical_id,&current.member.logical_relative,object_id,object_version,Some(*stored_bytes),IdentityState::Live)?==*current,"actual local upload logical membership changed");
   let observation=NativeLocalObservation{scope:self.scope,owner:self.owner,logical_id:current.logical_id,sequence:current.sequence,
    relative:current.member.logical_relative.clone(),native_id,source_generation:actual_generation.into(),logical_bytes:current.member.logical_len,logical_b3:current.member.logical_b3,observed_ms};
   self.record_local_native_observation(current,observation)
  }
  /// Positive final local native readback already held through restore index
  /// projection. No additional source open or digest beyond required restore.
  #[cfg(windows)]
  #[doc(hidden)] pub fn record_local_positive_restore(&self,current:&LogicalIdentity,lease:&super::restore_projection::local::LocalRestoreLease,observed_ms:u64)->Result<()>{
   let r=lease.receipt();
   ensure!(r.entry.size==current.member.logical_len&&r.entry.hash==hex(current.member.logical_b3)&&current.scope==self.scope&&current.owner==self.owner&&current.state==IdentityState::Live,"actual local restored receipt subject differs");
   let v=NativeLocalObservation{scope:self.scope,owner:self.owner,logical_id:current.logical_id,sequence:current.sequence,
    relative:current.member.logical_relative.clone(),native_id:r.native_id.clone(),source_generation:r.generation.clone(),logical_bytes:r.entry.size,logical_b3:current.member.logical_b3,observed_ms};
   self.record_local_native_observation(current,v)
  }
  fn record_local_native_observation(&self,current:&LogicalIdentity,observation:NativeLocalObservation)->Result<()>{
   observation.bind(current)?;
   let(raw,b3)=canonical(&observation)?;
   self.conn.execute("INSERT INTO remote_history_local_native(scope,owner,logical_id,sequence,raw,b3) VALUES(?1,?2,?3,?4,?5,?6) ON CONFLICT(scope,logical_id,sequence) DO NOTHING",params![hex(self.scope),hex(self.owner),hex(current.logical_id),current.sequence,raw,b3])?;
   // Do not overwrite any older different actual observation. If a same
   // digest file was later substituted locally, older native ID fails lookup.
   Ok(())
  }
 }
 /// Capture the optional prior positive identity before the delete-delay row
 /// is projected away. Only actual terminal CS-owned recycle, never native
 /// provider or permanent removal. Same durable group terminal transaction.
 pub(super) fn capture_recycled(tx:&rusqlite::Transaction<'_>,prior:&LogicalIdentity,op:&str,terminal:[u8;32],confirmed_ms:u64)->Result<()>{
  let row:Option<(String,Vec<u8>,String)>=tx.query_row("SELECT owner,raw,b3 FROM remote_history_local_native WHERE scope=?1 AND logical_id=?2 AND sequence=?3 AND group_op IS NULL",
   params![hex(prior.scope),hex(prior.logical_id),prior.sequence],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
  let Some((owner,raw,b3))=row else{return Ok(())};
  let v:NativeLocalObservation=decode(&raw,&b3)?;v.bind(prior)?;
  ensure!(owner==hex(prior.owner)&&op_id(op)&&terminal!=[0;32],"local native recycled group binding differs");
  let first:Option<u64>=tx.query_row("SELECT first_missing_ms FROM remote_delete_delay WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND phase=2 AND group_op=?4",
   params![hex(prior.scope),hex(prior.owner),prior.member.logical_relative.to_lowercase(),op],|r|r.get(0)).optional()?;
  let Some(first)=first else{return Ok(())};
  // No inferred deletion clock window; only prior positive and actual first
  // confirmed-missing observation. Clock drift disables optional reuse.
  if first<v.observed_ms||first>confirmed_ms{return Ok(())}
  ensure!(tx.execute("UPDATE remote_history_local_native SET group_op=?5,first_missing_ms=?6,group_proof=?7 WHERE scope=?1 AND owner=?2 AND logical_id=?3 AND sequence=?4 AND group_op IS NULL",
   params![hex(prior.scope),owner,hex(prior.logical_id),prior.sequence,op,first,hex(terminal)])?==1,"local native recycled observation CAS refused");Ok(())
 }
 #[derive(Clone,Debug)]
 pub(crate) struct NativeRecycleLookupReceipt{
  pub(crate) original_relative:String,pub(crate) native_id:String,pub(crate) bytes:u64,pub(crate) blake3:[u8;32],
  pub(crate) earliest_ms:u64,pub(crate) latest_ms:u64,
 }
 impl HistoryJournal{
  /// Actual CS-owned prior group, even after remote restore terminal, binds
  /// the optional original local native observation. No clock guessing.
  pub(crate) fn local_native_recycle_lookup(&self,group_op:&str)->Result<Option<NativeRecycleLookupReceipt>>{
   ensure!(op_id(group_op),"local native lookup group invalid");
   let row:Option<(String,Vec<u8>,String,u64,String)>=self.conn.query_row("SELECT owner,raw,b3,first_missing_ms,group_proof FROM remote_history_local_native WHERE scope=?1 AND group_op=?2",
    params![hex(self.scope),group_op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
   let Some((owner,raw,b3,first,terminal))=row else{return Ok(None)};
   let v:NativeLocalObservation=decode(&raw,&b3)?;v.validate()?;
   let remote=self.settled_group_action_receipt(group_op,cloudsync_base::remote_history::HistoryGroupAction::Recycle)?;
   ensure!(owner==hex(self.owner)&&v.scope==self.scope&&v.owner==self.owner&&remote.scope==self.scope&&remote.owner==self.owner&&remote.origin==Some(cloudsync_base::remote_recycle::RecycledGroupOrigin::Managed)
    &&hex(remote.proof)==terminal&&first>=v.observed_ms&&first<=remote.confirmed_unix_ms,"local native recycle group receipt differs");
   Ok(Some(NativeRecycleLookupReceipt{original_relative:v.relative,native_id:v.native_id,bytes:v.logical_bytes,blake3:v.logical_b3,earliest_ms:v.observed_ms,latest_ms:first}))
  }
 }
