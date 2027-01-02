//! Crash-safe, metadata-only ownership records for fresh native Local ingress.
//! Reuse the shared state.db authority. No payload bytes or per-part database.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use std::{fs::File,path::{Path,PathBuf},sync::{Arc,Mutex}};
use cloudsync_base::managed_local_security as security;
const RESERVED:i64=0;const CREATED:i64=1;const SEALED:i64=2;const ARMED:i64=3;const COMMITTED:i64=4;const ABANDONED:i64=5;const CLEANUP_ARMED:i64=6;
pub struct RawJournal{conn:Mutex<Connection>,scope:String,root:PathBuf,root_id:String}
pub struct ConfirmedIngress{native:String,source:cloudsync_transfer_io::source::StableSource}
impl ConfirmedIngress{
 pub fn native(&self)->&str{&self.native}
 pub fn legacy_file_key(&self)->&str{self.source.legacy_file_key()}
 pub fn verify(&self)->Result<()>{self.source.verify_unchanged()?;Ok(())}
}
pub(crate) struct CreatedReceipt{stage_relative:String,native:String,root_full:String,parent_full:String,acl:String}
impl CreatedReceipt{pub(crate) fn native(&self)->&str{&self.native}}
/// Constructed solely by an exact durable scope/held inode requalification.
pub(crate) struct ResumedMountSource{
 pub(crate) stage:cloudsync_transfer_io::file::Exclusive,pub(crate) path:PathBuf,
 pub(crate) target:PathBuf,pub(crate) parent_id:String,pub(crate) native:String,pub(crate) sealed:Option<(u64,String,Option<String>)>,
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum MountedSourceStatus{
 Writable,
 SealedRetry{logical_len:u64},
 ProjectionPending{logical_len:u64},
 Committed{logical_len:u64},
 Hold,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum MountedSessionMode{
 Fresh,
 TruncateExistingRaw,
}
pub(crate) struct MountedRawReplacementRecord{
 pub(crate) op:String,
 pub(crate) target:String,
 pub(crate) logical:String,
 pub(crate) recipe:String,
 pub(crate) replacement_op:String,
 pub(crate) replacement_b3:String,
 pub(crate) prior_op:String,
 pub(crate) prior_native:String,
 pub(crate) candidate_native:String,
 pub(crate) candidate_acl:String,
 pub(crate) phase:i64,
 pub(crate) len:Option<u64>,
 pub(crate) b3:Option<String>,
}
/// Only actual persisted v1/v2 recipes can select their digest algorithm.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum MountedRecipeVersion{LegacyV1=1,KeyedV2=2}
impl MountedRecipeVersion{
 fn from_stored(v:Option<i64>)->Result<Self>{match v{
  None|Some(1)=>Ok(Self::LegacyV1),Some(2)=>Ok(Self::KeyedV2),
  _=>anyhow::bail!("unknown retained mounted recipe version; preserve"),
 }}
}
/// Exact prior positively published mounted generation. Keeps stored and
/// logical hashes distinct; replacement of a whole new O_TRUNC body never
/// needs to decode or copy the old logical payload.
#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MountedPublishedBasis{
 op:String,target:String,logical:String,logical_len:u64,logical_b3:String,
 wire_len:u64,wire_b3:String,wire_native:String,recipe:String,
}
impl MountedPublishedBasis{
 pub(crate) fn op(&self)->&str{&self.op}
 pub(crate) fn recipe(&self)->&str{&self.recipe}
 pub(crate) fn wire_native(&self)->&str{&self.wire_native}
 pub(crate) fn wire_len(&self)->u64{self.wire_len}
 pub(crate) fn wire_b3(&self)->&str{&self.wire_b3}
 pub(crate) fn logical_len(&self)->u64{self.logical_len}
 pub(crate) fn logical_b3(&self)->&str{&self.logical_b3}
 /// Actual current native stored identity, not a pathname or logical digest
 /// substitute. The shared native replacement capture subsequently verifies
 /// the full old stored B3 and exact same full native ID before reservation.
 pub(crate) fn observe_old_entry(&self,root:&Path,target:&str)->Result<cloudsync_base::model::Entry>{
  ensure!(self.target==target,"mounted replacement target differs");
  let path=cloudsync_store::remote_store::local_path(root,target)?;
  let source=cloudsync_transfer_io::source::StableSource::open(&path)?;
  let reader=source.open_reader()?;
  ensure!(source.len()==self.wire_len&&cloudsync_store::remote_store::direct_local_file_id(&reader)?==self.wire_native,"mounted existing wire object is not the confirmed native generation");
  let entry=cloudsync_base::model::Entry{kind:"file".into(),size:self.wire_len,hash:self.wire_b3.clone(),file_key:source.legacy_file_key().to_owned(),..Default::default()};
  source.verify_unchanged()?;Ok(entry)
 }
}
struct Row{op:String,root_id:String,parent_id:String,target:String,stage:String,phase:i64,native:Option<String>,len:Option<u64>,b3:Option<String>,successor:Option<String>,retained_mount_source:bool,replacement:Option<String>,raw_same_inode:bool}
fn present(path:&Path)->Result<bool>{match path.symlink_metadata(){Ok(_)=>Ok(true),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}}
fn same_native(f:&File,id:&str)->Result<bool>{Ok(cloudsync_store::remote_store::direct_local_file_id(f)?==id)}
impl RawJournal{
 pub fn open(state:&Path,root:&Path,prefix:&str,scope:&str)->Result<Arc<Self>>{
  ensure!(cloudsync_base::model::valid_hash(scope),"raw ingress store scope invalid");
  let root=root.canonicalize()?;security::local_ntfs(&root)?;let root_id=security::identity(&root,true)?;
  let exported=cloudsync_store::remote_store::local_path(&root,prefix)?.canonicalize()?;
  let state=state.canonicalize()?;
  ensure!(!state.starts_with(&exported),"raw ingress metadata state overlaps exported tree");
  let mut conn=cloudsync_workspace_state::open(&state)?;
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress",1,|tx|{
   tx.execute_batch("CREATE TABLE local_ingress_intent(op TEXT PRIMARY KEY,scope TEXT NOT NULL,root_id TEXT NOT NULL,parent_id TEXT NOT NULL,target TEXT NOT NULL,target_guard TEXT NOT NULL,stage TEXT NOT NULL,stage_guard TEXT NOT NULL,native TEXT,len INTEGER,b3 TEXT,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 6),UNIQUE(scope,stage)); CREATE UNIQUE INDEX local_ingress_active_target ON local_ingress_intent(scope,target_guard) WHERE phase NOT IN (4,5);")?;Ok(())
  })?;ensure!(conn.query_row("SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='local_ingress_intent'",[],|r|r.get::<_,i64>(0))?==1,"raw ingress schema incomplete");
  // Never infer a new ownership receipt for a legacy pending stage. The
  // additive component is in the same authority and retains those rows as HOLD.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_owner",1,|tx|{
   tx.execute_batch("CREATE TABLE local_ingress_owned_receipt(op TEXT PRIMARY KEY,scope TEXT NOT NULL,native TEXT NOT NULL,root_full TEXT NOT NULL,parent_full TEXT NOT NULL,acl TEXT NOT NULL); CREATE INDEX local_ingress_pending_scope ON local_ingress_intent(scope,op) WHERE phase NOT IN(4,5);")?;Ok(())
  })?;
  // Same existing state authority. A sealed logical ingress may hand its
  // exact target reservation to ONE separately owned final wire candidate.
  // Its original native receipt remains until that successor is terminal.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_transform",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN successor TEXT;
    DROP INDEX local_ingress_active_target;
    CREATE UNIQUE INDEX local_ingress_active_target ON local_ingress_intent(scope,target_guard) WHERE phase NOT IN(4,5) AND successor IS NULL;
    CREATE UNIQUE INDEX local_ingress_transform_successor ON local_ingress_intent(scope,successor) WHERE successor IS NOT NULL;")?;Ok(())
  })?;
  // Mounted random-write sources may already have acknowledged writes to
  // applications. Ordinary HTTP ingress cleanup is not authority to discard
  // such a source, including after a known-abandoned transformed successor.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_source",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN retained_mount_source INTEGER NOT NULL DEFAULT 0 CHECK(retained_mount_source IN(0,1));
     CREATE INDEX local_ingress_mount_pending_target ON local_ingress_intent(scope,target_guard) WHERE retained_mount_source=1 AND phase NOT IN(4,5);")?;Ok(())
  })?;
  // Immutable per-operation logical mapping and effective recipe witness.
  // A crash before this binding never permits guessing policy on resume.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_policy",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN mount_logical TEXT;
     ALTER TABLE local_ingress_intent ADD COLUMN mount_recipe TEXT;")?;Ok(())
  })?;
  // Version is nullable ONLY for pre-existing positively bound v1 rows.
  // Never rewrite their authenticated recipe digest or upgrade by guessing.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_recipe_identity",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN mount_recipe_version INTEGER CHECK(mount_recipe_version IN(1,2));")?;Ok(())
  })?;
  // A retained logical source for existing-target O_TRUNC is distinct from
  // create-only ingress. It binds the existing shared native replacement
  // reservation before any source bytes are written or acknowledged.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_replacement",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN mount_replacement_op TEXT;
      ALTER TABLE local_ingress_intent ADD COLUMN mount_replacement_b3 TEXT;
      ALTER TABLE local_ingress_intent ADD COLUMN mount_prior_native TEXT;
      CREATE UNIQUE INDEX local_ingress_mount_replacement ON local_ingress_intent(scope,mount_replacement_op) WHERE mount_replacement_op IS NOT NULL;")?;Ok(())
  })?;
  // One existing mounted row projects the actual current logical/stored
  // basis; native replacement receipts stay authoritative for publication.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_projection",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN mount_current INTEGER NOT NULL DEFAULT 0 CHECK(mount_current IN(0,1));
    ALTER TABLE local_ingress_intent ADD COLUMN mount_prior_op TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_final_native TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_final_len INTEGER;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_final_b3 TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_final_codec TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_result_receipt TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_projection TEXT;
    CREATE UNIQUE INDEX local_ingress_mount_current ON local_ingress_intent(scope,target_guard) WHERE mount_current=1;")?;Ok(())
  })?;
  // Prepared wire proof before the first native rename. Codec, stored B3
  // and native final-stage locator are durable, never guessed on restart.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_prepared",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN mount_prepared_codec TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_prepared_native TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_prepared_len INTEGER;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_prepared_b3 TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_prepared_stage TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_prepared_guard TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_quarantine_stage TEXT;
    ALTER TABLE local_ingress_intent ADD COLUMN mount_quarantine_guard TEXT;
    CREATE INDEX local_ingress_mount_prepared_stage ON local_ingress_intent(scope,mount_prepared_guard) WHERE mount_prepared_guard IS NOT NULL;
    CREATE INDEX local_ingress_mount_quarantine ON local_ingress_intent(scope,mount_quarantine_guard) WHERE mount_quarantine_guard IS NOT NULL;")?;Ok(())
  })?;
  // Direct raw O_TRUNC same-inode replacement writes directly into the
  // target-parent NativeBoundCandidate. Separate from transformed replacement
  // (where mount_final_native != native) and never auto-cleaned by RawJournal.
  cloudsync_workspace_state::ensure_schema(&mut conn,"serve_raw_ingress_mount_raw_replace",1,|tx|{
   tx.execute_batch("ALTER TABLE local_ingress_intent ADD COLUMN mount_raw_same_inode INTEGER NOT NULL DEFAULT 0 CHECK(mount_raw_same_inode IN(0,1));
    ALTER TABLE local_ingress_intent ADD COLUMN mount_candidate_acl TEXT;")?;Ok(())
  })?;
  let journal=Arc::new(Self{conn:Mutex::new(conn),scope:scope.into(),root,root_id});
  journal.recover()?;Ok(journal)
 }
 pub(crate) fn verify_root(&self,root:&Path)->Result<()>{ensure!(root.canonicalize()?==self.root&&security::identity(&self.root,true)?==self.root_id,"raw ingress root generation changed");Ok(())}
 pub(crate) fn reserve(&self,root:&Path,target:&str,stage:&str,parent_id:&str)->Result<String>{
  self.reserve_source(root,target,stage,parent_id,false)
 }
 /// No external pathname is accepted here: the native ingress creator chooses
 /// its actual same-parent CREATE_NEW name and subsequently binds native ID.
 pub(crate) fn reserve_retained_mount_source(&self,root:&Path,target:&str,stage:&str,parent_id:&str)->Result<String>{
  self.reserve_source(root,target,stage,parent_id,true)
 }
 fn reserve_source(&self,root:&Path,target:&str,stage:&str,parent_id:&str,retained_mount_source:bool)->Result<String>{
  self.verify_root(root)?;let target_path=cloudsync_store::remote_store::local_path(&self.root,target)?;let stage_path=cloudsync_store::remote_store::local_path(&self.root,stage)?;
  ensure!(target_path!=stage_path&&target_path.parent()==stage_path.parent()&&!present(&stage_path)?&&!present(&target_path)?,"raw ingress exact namespace occupied");
  let op=cloudsync_base::model::new_id();let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let guard=target.to_lowercase();
  // A linked retained source owns this logical destination even if a final
  // wire candidate has failed. The ordinary partial unique target index
  // excludes linked source rows by design, so fence them explicitly here.
  ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent WHERE scope=?1 AND target_guard=?2 AND retained_mount_source=1 AND phase NOT IN(4,5))",params![self.scope,guard],|r|r.get::<_,bool>(0))?,"retained mounted source requires explicit owned recovery");
  tx.execute("INSERT INTO local_ingress_intent(op,scope,root_id,parent_id,target,target_guard,stage,stage_guard,native,len,b3,phase,retained_mount_source) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL,0,?9)",params![op,self.scope,self.root_id,parent_id,target,guard,stage,stage.to_lowercase(),retained_mount_source])?;tx.commit()?;Ok(op)
 }
 /// Separate existing-target logical source reservation. The old stored
 /// generation is retained; no bytes are copied/decoded by an O_TRUNC open.
 /// The actual native replacement reservation already exists in this exact
 /// state.db. A crash in the gap is HOLD and cannot be treated as fresh.
 pub(crate) fn verify_replacement_target(&self,root:&Path,target:&str,admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission)->Result<()>{
  self.verify_root(root)?;
  ensure!(admission.scope()==self.scope&&admission.target()==target,"mounted existing target scope differs");
  let path=cloudsync_store::remote_store::local_path(&self.root,target)?;
  ensure!(same_native(&open_attributes(&path)?,admission.old_native())?,"mounted replacement old native generation changed");Ok(())
 }
 pub(crate) fn reserve_retained_replacement_source(&self,root:&Path,stage:&str,parent_id:&str,admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission)->Result<String>{
  self.verify_root(root)?;ensure!(admission.scope()==self.scope,"mounted replacement scope differs");
  let target=admission.target();let target_path=cloudsync_store::remote_store::local_path(&self.root,target)?;let stage_path=cloudsync_store::remote_store::local_path(&self.root,stage)?;
  ensure!(target_path!=stage_path&&target_path.parent()==stage_path.parent()&&!present(&stage_path)?&&present(&target_path)?,"mounted replacement namespace differs");
  let old=open_attributes(&target_path)?;
  ensure!(same_native(&old,admission.old_native())?,"mounted replacement old native generation changed");
  drop(old);
  let op=cloudsync_base::model::new_id();let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let reserved:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_replacement_intent WHERE scope=?1 AND target=?2 COLLATE BINARY AND op=?3 AND phase=-2 AND reserved_b3=?4 AND b3=?4 AND bound IS NULL AND receipt IS NULL)",
    params![self.scope,target,admission.op(),admission.reservation_b3()],|r|r.get(0))?;
  ensure!(reserved,"mounted old target replacement reservation not positively reserved");
  let guard=target.to_lowercase();
  ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent WHERE scope=?1 AND target_guard=?2 AND phase NOT IN(4,5))",params![self.scope,guard],|r|r.get::<_,bool>(0))?,"mounted source target already pending");
  tx.execute("INSERT INTO local_ingress_intent(op,scope,root_id,parent_id,target,target_guard,stage,stage_guard,native,len,b3,phase,retained_mount_source,mount_replacement_op,mount_replacement_b3,mount_prior_native)
    VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL,0,1,?9,?10,?11)",
    params![op,self.scope,self.root_id,parent_id,target,guard,stage,stage.to_lowercase(),admission.op(),admission.reservation_b3(),admission.old_native()])?;
  tx.commit()?;Ok(op)
 }
 /// Exact same-state reservation plus sealed actual retained source. The
 /// prepared replacement candidate may not be selected by a path or by
 /// any other logical source, even if its bytes happen to match.
 pub(crate) fn require_replacement_source_binding(&self,op:&str,native:&str,len:u64,b3:&str,admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission)->Result<()>{
  ensure!(admission.scope()==self.scope,"mounted replacement source authority differs");
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let matched:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent i JOIN native_replacement_intent r ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target
      WHERE i.op=?1 AND i.scope=?2 AND i.target=?3 AND i.native=?4 AND i.len=?5 AND i.b3=?6 AND i.phase=2 AND i.retained_mount_source=1
      AND i.mount_replacement_op=?7 AND i.mount_replacement_b3=?8 AND i.mount_prior_native=?9
      AND r.phase=-2 AND r.reserved_b3=?8 AND r.b3=?8 AND r.bound IS NULL AND r.receipt IS NULL)",
   params![op,self.scope,admission.target(),native,len,b3,admission.op(),admission.reservation_b3(),admission.old_native()],|r|r.get(0))?;
  ensure!(matched,"sealed mounted source or exact native replacement reserve changed");Ok(())
 }
 /// Exact sealed logical source transfers its existing target reservation
 /// to the actual final wire inode in the same metadata transaction. Never
 /// exposes a window for another ingress to claim the final target, and
 /// never treats the old logical stage as disposable while outcome unknown.
 pub(crate) fn reserve_transform_successor(&self,root:&Path,source_op:&str,source_native:&str,source_len:u64,source_b3:&str,
  target:&str,stage:&str,parent_id:&str)->Result<String>{
  self.verify_root(root)?;
  let target_path=cloudsync_store::remote_store::local_path(&self.root,target)?;
  let stage_path=cloudsync_store::remote_store::local_path(&self.root,stage)?;
  ensure!(target_path!=stage_path&&target_path.parent()==stage_path.parent()&&!present(&stage_path)?&&!present(&target_path)?,"transformed ingress exact target or stage occupied");
  ensure!(cloudsync_base::model::valid_hash(source_b3),"transformed ingress sealed digest invalid");
  let op=cloudsync_base::model::new_id();let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let owned:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent i JOIN local_ingress_owned_receipt o ON o.op=i.op AND o.scope=i.scope AND o.native=i.native WHERE i.op=?1 AND i.scope=?2 AND i.root_id=?3 AND i.parent_id=?4 AND i.target=?5 AND i.native=?6 AND i.len=?7 AND i.b3=?8 AND i.phase=2 AND i.successor IS NULL AND i.mount_replacement_op IS NULL)",
   params![source_op,self.scope,self.root_id,parent_id,target,source_native,source_len,source_b3],|r|r.get(0))?;
  ensure!(owned,"transformed ingress exact sealed source reservation differs");
  ensure!(tx.execute("UPDATE local_ingress_intent SET successor=?3 WHERE op=?1 AND scope=?2 AND phase=2 AND successor IS NULL",params![source_op,self.scope,op])?==1,"transformed ingress one-use successor reservation refused");
  tx.execute("INSERT INTO local_ingress_intent(op,scope,root_id,parent_id,target,target_guard,stage,stage_guard,native,len,b3,phase) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,NULL,NULL,NULL,0)",params![op,self.scope,self.root_id,parent_id,target,target.to_lowercase(),stage,stage.to_lowercase()])?;
  tx.commit()?;Ok(op)
 }
 /// Called only with the original CREATE_NEW handle and the already-held
 /// actual ancestor chain, before any body I/O. No path reopening or guessing.
 pub(crate) fn capture_created(&self,stage_relative:&str,path:&Path,stage:&File,parents:&[File])->Result<CreatedReceipt>{
  ensure!(path.starts_with(&self.root)&&path!=self.root&&cloudsync_store::remote_store::local_path(&self.root,stage_relative)?==path,"stage outside owned ingress root or differs from reserved locator");
  security::locked_path_matches(stage,path)?;
  let(root_full,parent_full)=self.held_directory_ids(path,parents)?;
  let native=cloudsync_store::remote_store::direct_local_file_id(stage)?;
  let acl=security::acl_fingerprint_handle(stage)?;
  Ok(CreatedReceipt{stage_relative:stage_relative.to_owned(),native,root_full,parent_full,acl})
 }
 fn held_directory_ids(&self,path:&Path,parents:&[File])->Result<(String,String)>{
  ensure!(path.starts_with(&self.root)&&path!=self.root&&parents.len()==path.parent().context("ingress parent")?.ancestors().count(),"ingress ancestor chain differs");
  let root_index=self.root.ancestors().count().checked_sub(1).context("ingress root chain")?;
  let root=parents.get(root_index).context("ingress held root")?;
  ensure!(cloudsync_base::model::ordinary_handle_identity(root,true)?==self.root_id,"ingress held root differs");
  Ok((cloudsync_base::model::ordinary_directory_full_identity_handle(root)?,cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("ingress held parent")?)?))
 }
 pub(crate) fn created(&self,op:&str,receipt:&CreatedReceipt)->Result<()>{
  let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  ensure!(tx.execute("UPDATE local_ingress_intent SET native=?3,phase=1 WHERE op=?1 AND scope=?2 AND phase=0 AND stage=?4 AND root_id=?5",params![op,self.scope,receipt.native,receipt.stage_relative,self.root_id])?==1,"raw ingress create receipt mismatch");
  tx.execute("INSERT INTO local_ingress_owned_receipt VALUES(?1,?2,?3,?4,?5,?6)",params![op,self.scope,receipt.native,receipt.root_full,receipt.parent_full,receipt.acl])?;tx.commit()?;Ok(())
 }
 fn owned_receipt(&self,op:&str,native:&str,stage_relative:&str)->Result<CreatedReceipt>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  c.query_row("SELECT native,root_full,parent_full,acl FROM local_ingress_owned_receipt WHERE op=?1 AND scope=?2 AND native=?3",params![op,self.scope,native],|r|Ok(CreatedReceipt{stage_relative:stage_relative.to_owned(),native:r.get(0)?,root_full:r.get(1)?,parent_full:r.get(2)?,acl:r.get(3)?})).optional()?.context("no exact durable ingress ownership receipt; preserve legacy or unknown stage")
 }


 /// Resume only a never-sealed, never-dispatched acknowledged mounted source.
 /// The authenticated mount supplies the opaque operation ID and its canonical
 /// selected target, never any arbitrary local stage pathname.
 pub(crate) fn resume_retained_mounted_source(&self,root:&Path,target_relative:&str,op:&str)->Result<ResumedMountSource>{
  self.resume_retained_source(root,target_relative,op,false)
 }
 /// Sealed retry is read-only source admission, never mutable resume. An
 /// earlier successor is eligible only when its actual durable phase is
 /// ABANDONED, not when publication/cleanup outcome might be unknown.
 pub(crate) fn resume_retained_sealed_source(&self,root:&Path,target_relative:&str,op:&str)->Result<ResumedMountSource>{
  self.resume_retained_source(root,target_relative,op,true)
 }
 fn resume_retained_source(&self,root:&Path,target_relative:&str,op:&str,sealed:bool)->Result<ResumedMountSource>{
  self.verify_root(root)?;
  let load=||->Result<(String,String,String,Option<u64>,Option<String>,Option<String>)>{
   let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
   c.query_row("SELECT stage,parent_id,native,len,b3,successor FROM local_ingress_intent i WHERE op=?1 AND scope=?2 AND root_id=?3 AND target=?4 AND retained_mount_source=1 AND native IS NOT NULL AND mount_replacement_op IS NULL
   AND ((NOT ?5 AND phase=1 AND successor IS NULL AND len IS NULL AND b3 IS NULL) OR (?5 AND phase=2 AND len IS NOT NULL AND b3 IS NOT NULL AND (successor IS NULL OR EXISTS(SELECT 1 FROM local_ingress_intent s WHERE s.op=i.successor AND s.scope=i.scope AND s.root_id=i.root_id AND s.parent_id=i.parent_id AND s.target=i.target AND s.phase=5))))",
    params![op,self.scope,self.root_id,target_relative,sealed],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?.context("mounted source not exactly resumable; retain unknown/published outcome")
  };
  let (relative,parent_id,native,len,b3,successor)=load()?;
  let target=cloudsync_store::remote_store::local_path(&self.root,target_relative)?;let path=cloudsync_store::remote_store::local_path(&self.root,&relative)?;
  ensure!(path!=target&&path.parent()==target.parent(),"mounted source saved namespace differs");
  let ownership=self.owned_receipt(op,&native,&relative)?;
  let(stage_path,parents)=cloudsync_store::remote_store::direct_local_path_lease(root,&relative)?.context("mounted source parent absent")?;
  ensure!(stage_path==path&&!present(&target)?,"mounted source target occupied or stage mapping changed");
  let(root_full,parent_full)=self.held_directory_ids(&path,&parents)?;
  ensure!(root_full==ownership.root_full&&parent_full==ownership.parent_full&&cloudsync_base::model::ordinary_handle_identity(parents.last().context("mounted source held parent missing")?,true)?==parent_id,"mounted source held root or parent changed");
  ensure!(security::private_dir_identity(target.parent().context("mounted source parent missing")?)?==parent_id,"mounted source parent private authority changed");
  let stage=security::reopen_owned_random_stage_io(&path,|file|{
   ensure!(same_native(file,&native)?&&security::acl_fingerprint_handle(file)?==ownership.acl,"mounted source identity or ACL changed");
   security::private_file_locked(file)?;security::locked_path_matches(file,&path)
  })?;drop(parents);
  // No DB mutex is held across native operations. The exclusive same inode
  // now denies another native opener, then the exact accumulated row must
  // still be the source we admitted, never a fresh reservation by name.
  ensure!(load()?==(relative,parent_id.clone(),native.clone(),len,b3.clone(),successor.clone()),"mounted source durable phase changed");
  let sealed=if sealed{Some((len.context("sealed mounted extent missing")?,b3.context("sealed mounted digest missing")?,successor))}else{None};
  Ok(ResumedMountSource{stage,path,target,parent_id,native,sealed})
 }

 /// Only the actual current held actor with positive pre-call or system-call
 /// rejection may revert this retained raw publication arm. A response loss,
 /// crash or arbitrary recovery inspection cannot call this transition.
 pub(crate) fn disarm_retained_known_unpublished(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{
  self.cas("UPDATE local_ingress_intent SET phase=2 WHERE op=?1 AND scope=?2 AND native=?3 AND len=?4 AND b3=?5 AND phase=3 AND retained_mount_source=1 AND successor IS NULL",params![op,self.scope,native,len,b3])
 }
 /// The caller holds and independently readback-verifies the sealed logical
 /// inode. Return its target reservation only after the linked successor is
 /// definitively abandoned; the old attempt row itself is never removed.
 pub(crate) fn reset_retained_abandoned_successor(&self,op:&str,native:&str,len:u64,b3:&str,abandoned:&str)->Result<()>{
  self.cas("UPDATE local_ingress_intent SET successor=NULL WHERE op=?1 AND scope=?2 AND native=?3 AND len=?4 AND b3=?5 AND phase=2 AND retained_mount_source=1 AND successor=?6 AND EXISTS(SELECT 1 FROM local_ingress_intent s WHERE s.op=?6 AND s.scope=local_ingress_intent.scope AND s.root_id=local_ingress_intent.root_id AND s.parent_id=local_ingress_intent.parent_id AND s.target=local_ingress_intent.target AND s.phase=5)",params![op,self.scope,native,len,b3,abandoned])
 }


 fn exact_relative_locator(&self,path:&Path)->Result<String>{
  let relative=path.strip_prefix(&self.root)?.to_str().context("mounted candidate locator not Unicode")?.replace(std::path::MAIN_SEPARATOR,"/");
  ensure!(cloudsync_base::model::valid_path(&relative)&&cloudsync_store::remote_store::local_path(&self.root,&relative)?==path,"mounted candidate locator outside exact root");Ok(relative)
 }
 /// Bind the exact native candidate locator BEFORE any wire body bytes.
 /// Its authoritative native reservation is already phase CandidateBound;
 /// the mount may hide only this native inode, never a same-name stranger.
 pub(crate) fn bind_mounted_replacement_candidate(&self,op:&str,source_native:&str,
  admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission,stage:&Path,quarantine:&Path,
  wire_native:&str)->Result<()>{
  ensure!(wire_native!=source_native,"mounted transformed candidate aliases logical source");
  let relative=self.exact_relative_locator(stage)?;let quarantine_relative=self.exact_relative_locator(quarantine)?;
  let target=cloudsync_store::remote_store::local_path(&self.root,admission.target())?;
  ensure!(stage!=quarantine&&stage.parent()==target.parent()&&quarantine.parent()==target.parent()&&stage!=target&&quarantine!=target,"mounted prepared native locators differ");
  self.cas("UPDATE local_ingress_intent SET mount_prepared_native=?4,mount_prepared_stage=?5,mount_prepared_guard=?6,mount_quarantine_stage=?7,mount_quarantine_guard=?8
   WHERE scope=?1 AND op=?2 AND native=?3 AND phase=2 AND retained_mount_source=1 AND mount_replacement_op=?9 AND mount_replacement_b3=?10
   AND mount_prepared_stage IS NULL AND mount_projection IS NULL
   AND EXISTS(SELECT 1 FROM native_replacement_intent r WHERE r.scope=local_ingress_intent.scope AND r.op=?9 AND r.target=local_ingress_intent.target AND r.phase=-1 AND r.reserved_b3=?10 AND r.bound IS NOT NULL)",
   params![self.scope,op,source_native,wire_native,relative,relative.to_lowercase(),quarantine_relative,quarantine_relative.to_lowercase(),admission.op(),admission.reservation_b3()])
 }
 /// Complete actual prepared wire digest/recipe after native seal and
 /// before the first old/new rename. A restart never guesses this codec.
 pub(crate) fn bind_mounted_replacement_prepared(&self,op:&str,source_native:&str,
  admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission,wire_native:&str,wire_len:u64,wire_b3:&str,codec:&str)->Result<()>{
  ensure!(wire_native!=source_native&&cloudsync_base::model::valid_hash(wire_b3)&&matches!(codec,"gzip"|"zstd"|"crypt"|"gzip+crypt"|"zstd+crypt"),"mounted prepared wire proof invalid");
  self.cas("UPDATE local_ingress_intent SET mount_prepared_codec=?4,mount_prepared_len=?6,mount_prepared_b3=?7
   WHERE scope=?1 AND op=?2 AND native=?3 AND phase=2 AND retained_mount_source=1 AND mount_prepared_native=?5 AND mount_prepared_stage IS NOT NULL AND mount_quarantine_stage IS NOT NULL
   AND mount_replacement_op=?8 AND mount_replacement_b3=?9 AND mount_prepared_codec IS NULL AND mount_projection IS NULL
   AND EXISTS(SELECT 1 FROM native_replacement_intent r WHERE r.scope=local_ingress_intent.scope AND r.op=?8 AND r.target=local_ingress_intent.target AND r.phase=0 AND r.reserved_b3=?9 AND r.bound IS NOT NULL)",
   params![self.scope,op,source_native,codec,wire_native,wire_len,wire_b3,admission.op(),admission.reservation_b3()])
 }
 pub(crate) fn require_mounted_replacement_prepared(&self,op:&str,source_native:&str,wire_native:&str,wire_len:u64,wire_b3:&str,codec:&str)->Result<()>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let ok:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent i JOIN native_replacement_intent r ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target
    WHERE i.scope=?1 AND i.op=?2 AND i.native=?3 AND i.phase=2 AND i.mount_prepared_native=?4 AND i.mount_prepared_len=?5 AND i.mount_prepared_b3=?6 AND i.mount_prepared_codec=?7
      AND i.mount_prepared_stage IS NOT NULL AND i.mount_quarantine_stage IS NOT NULL AND r.reserved_b3=i.mount_replacement_b3 AND r.phase BETWEEN 0 AND 8)",
   params![self.scope,op,source_native,wire_native,wire_len,wire_b3,codec],|r|r.get(0))?;
  ensure!(ok,"mounted prepared wire recipe/terminal authority absent or differs");Ok(())
 }

 /// First known existing mounted generation only. Unknown/foreign or a
 /// second independent positive prior is not a replacement admission. Later
 /// replacement projection must update a single authoritative current basis,
 /// not guess "latest" from timestamps or operation IDs.
 pub(crate) fn committed_mounted_basis(&self,target:&str,logical:&str)->Result<MountedPublishedBasis>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  self.current_mounted_basis(&c,target,logical)
 }
 fn current_mounted_basis(&self,c:&Connection,target:&str,logical:&str)->Result<MountedPublishedBasis>{
  let current:Option<String>=c.query_row("SELECT op FROM local_ingress_intent WHERE scope=?1 AND target_guard=?2 AND mount_current=1",params![self.scope,target.to_lowercase()],|r|r.get(0)).optional()?;
  if let Some(op)=current{
   let basis=c.query_row("SELECT i.mount_recipe,i.len,i.b3,i.mount_final_len,i.mount_final_b3,i.mount_final_native
     FROM local_ingress_intent i JOIN native_replacement_intent r ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target
     WHERE i.op=?1 AND i.scope=?2 AND i.root_id=?3 AND i.target=?4 AND i.mount_logical=?5 AND i.mount_current=1
      AND ((i.mount_raw_same_inode=0 AND i.phase IN(2,5,6))
        OR (i.mount_raw_same_inode=1 AND i.phase=4 AND i.mount_final_native=i.native AND i.mount_final_codec='plain' AND i.mount_final_len=i.len AND i.mount_final_b3=i.b3))
      AND r.phase=8 AND r.reserved_b3=i.mount_replacement_b3 AND r.receipt_b3=i.mount_result_receipt AND r.projection=i.mount_projection",
     params![op,self.scope,self.root_id,target,logical],|row|Ok(MountedPublishedBasis{op:op.clone(),target:target.to_owned(),logical:logical.to_owned(),recipe:row.get(0)?,
      logical_len:row.get(1)?,logical_b3:row.get(2)?,wire_len:row.get(3)?,wire_b3:row.get(4)?,wire_native:row.get(5)?}))
      .optional()?.context("mounted current replacement projection not settled; no fallback to prior")?;
   ensure!(cloudsync_base::model::valid_hash(&basis.recipe)&&cloudsync_base::model::valid_hash(&basis.logical_b3)&&cloudsync_base::model::valid_hash(&basis.wire_b3)&&!basis.wire_native.is_empty(),"mounted current basis incomplete");
   return Ok(basis)
  }
  let mut q=c.prepare("SELECT i.op,i.mount_recipe,i.len,i.b3,
    CASE WHEN i.successor IS NULL THEN i.len ELSE s.len END,
    CASE WHEN i.successor IS NULL THEN i.b3 ELSE s.b3 END,
    CASE WHEN i.successor IS NULL THEN i.native ELSE s.native END
    FROM local_ingress_intent i LEFT JOIN local_ingress_intent s ON s.op=i.successor AND s.scope=i.scope AND s.root_id=i.root_id AND s.parent_id=i.parent_id AND s.target=i.target AND s.retained_mount_source=0
    WHERE i.scope=?1 AND i.root_id=?2 AND i.target=?3 AND i.mount_logical=?4 AND i.retained_mount_source=1 AND i.mount_replacement_op IS NULL
      AND ((i.phase=4 AND i.successor IS NULL) OR (i.phase IN(2,5,6) AND i.successor IS NOT NULL AND s.phase=4 AND s.native!=i.native)) LIMIT 2")?;
  let mut rows=q.query(params![self.scope,self.root_id,target,logical])?;
  let row=rows.next()?.context("no exact committed mounted prior basis")?;
  let basis=MountedPublishedBasis{op:row.get(0)?,target:target.to_owned(),logical:logical.to_owned(),recipe:row.get(1)?,
   logical_len:row.get(2)?,logical_b3:row.get(3)?,wire_len:row.get(4)?,wire_b3:row.get(5)?,wire_native:row.get(6)?};
  ensure!(rows.next()?.is_none()&&cloudsync_base::model::valid_hash(&basis.recipe)&&cloudsync_base::model::valid_hash(&basis.logical_b3)
    &&cloudsync_base::model::valid_hash(&basis.wire_b3)&&!basis.wire_native.is_empty(),"prior mounted basis ambiguous or incomplete");
  Ok(basis)
 }

 /// Project the exact positive native replacement event and original
 /// logical source together. No current-pointer inference or native commit
 /// replay; prior and resulting representations are separate typed receipts.
 pub(crate) fn project_mounted_replacement(&self,source_op:&str,native:&str,len:u64,b3:&str,prior:&MountedPublishedBasis,
  actual:&cloudsync_base::native_replacement::NativeStandaloneWireReceipt,codec:&str)->Result<String>{
  ensure!(actual.scope()==self.scope&&actual.target()==prior.target&&actual.prior_native()==prior.wire_native
    &&actual.prior_wire_len()==prior.wire_len&&actual.prior_wire_b3()==prior.wire_b3
    &&actual.wire_native()!=native&&cloudsync_base::model::valid_hash(b3)&&cloudsync_base::model::valid_hash(actual.wire_b3())
    &&matches!(codec,"gzip"|"zstd"|"crypt"|"gzip+crypt"|"zstd+crypt"),"mounted replacement prior/new wire receipt differs");
  let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let receipt_ok:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_replacement_intent WHERE scope=?1 AND op=?2 AND target=?3 AND phase IN(7,8) AND receipt_b3=?4)",
   params![self.scope,actual.op(),actual.target(),actual.receipt_b3()],|r|r.get(0))?;
  ensure!(receipt_ok,"mounted replacement native terminal receipt unavailable");
  let source:(String,String,Option<String>,Option<String>)=tx.query_row("SELECT mount_logical,mount_recipe,mount_projection,mount_prior_op FROM local_ingress_intent WHERE scope=?1 AND op=?2 AND native=?3 AND len=?4 AND b3=?5
   AND root_id=?6 AND target=?7 AND mount_replacement_op=?8 AND mount_prior_native=?9 AND phase IN(2,5,6) AND retained_mount_source=1 AND mount_raw_same_inode=0
   AND mount_prepared_native=?10 AND mount_prepared_len=?11 AND mount_prepared_b3=?12 AND mount_prepared_codec=?13
   AND EXISTS(SELECT 1 FROM native_replacement_intent r WHERE r.scope=local_ingress_intent.scope AND r.op=local_ingress_intent.mount_replacement_op AND r.target=local_ingress_intent.target AND r.reserved_b3=local_ingress_intent.mount_replacement_b3)",
   params![self.scope,source_op,native,len,b3,self.root_id,actual.target(),actual.op(),actual.prior_native(),actual.wire_native(),actual.wire_len(),actual.wire_b3(),codec],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).context("mounted replacement retained logical source differs")?;
  ensure!(source.0==prior.logical&&cloudsync_base::model::valid_hash(&source.1),"mounted replacement logical binding differs");
  let digest=blake3::hash(&serde_json::to_vec(&("mounted-native-replacement-projection-v1",&self.scope,source_op,&prior.op,&source.0,&source.1,native,len,b3,
   actual.op(),actual.receipt_b3(),actual.wire_native(),actual.wire_len(),actual.wire_b3(),codec))?).to_hex().to_string();
  if let Some(existing)=source.2{
   ensure!(existing==digest&&source.3.as_deref()==Some(prior.op.as_str()),"mounted replacement projection retry differs");
   let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent WHERE scope=?1 AND op=?2 AND mount_current=1 AND mount_final_native=?3 AND mount_final_len=?4 AND mount_final_b3=?5 AND mount_final_codec=?6 AND mount_result_receipt=?7)",
    params![self.scope,source_op,actual.wire_native(),actual.wire_len(),actual.wire_b3(),codec,actual.receipt_b3()],|r|r.get(0))?;
   ensure!(matches,"mounted existing projection receipt differs");tx.commit()?;return Ok(digest)
  }
  ensure!(self.current_mounted_basis(&tx,&prior.target,&prior.logical)?==*prior,"mounted replacement prior projection changed");
  ensure!(tx.execute("UPDATE local_ingress_intent SET mount_current=0 WHERE scope=?1 AND op=?2 AND target=?3 AND retained_mount_source=1",params![self.scope,prior.op,prior.target])?==1,"mounted old current projection absent");
  ensure!(tx.execute("UPDATE local_ingress_intent SET mount_current=1,mount_prior_op=?3,mount_final_native=?4,mount_final_len=?5,mount_final_b3=?6,mount_final_codec=?7,mount_result_receipt=?8,mount_projection=?9
   WHERE scope=?1 AND op=?2 AND phase=2 AND mount_projection IS NULL",params![self.scope,source_op,prior.op,actual.wire_native(),actual.wire_len(),actual.wire_b3(),codec,actual.receipt_b3(),digest])?==1,"mounted new current projection CAS failed");
  tx.commit()?;Ok(digest)
 }
 /// Register an opaque session bound directly to a target-parent
 /// NativeBoundCandidate for raw O_TRUNC replacement. No separate logical
 /// ingress file is created. Prior basis and CandidateBound native row are
 /// verified in the same Immediate SQLite transaction.
 #[allow(clippy::too_many_arguments)]
 pub(crate) fn register_mounted_raw_replacement(&self,root:&Path,session_op:&str,logical:&str,recipe:&str,
  prior:&MountedPublishedBasis,admission:&cloudsync_base::native_replacement::NativeReplacementSourceAdmission,
  stage:&Path,quarantine:&Path,candidate:&File,parents:&[File],parent_id:&str,candidate_native:&str,candidate_acl:&str)->Result<()>{
  self.verify_root(root)?;
  ensure!(!logical.is_empty()&&cloudsync_base::model::valid_hash(recipe)&&admission.scope()==self.scope&&admission.target()==prior.target
   &&admission.old_native()==prior.wire_native&&candidate_native!=prior.wire_native,"mounted raw replacement registration invalid");
  let stage_rel=self.exact_relative_locator(stage)?;
  let quarantine_rel=self.exact_relative_locator(quarantine)?;
  let target_path=cloudsync_store::remote_store::local_path(&self.root,&prior.target)?;
  ensure!(stage!=quarantine&&stage.parent()==target_path.parent()&&quarantine.parent()==target_path.parent()&&stage!=target_path&&quarantine!=target_path,"mounted raw replacement locators differ");
  let receipt=self.capture_created(&stage_rel,stage,candidate,parents)?;
  ensure!(receipt.native==candidate_native&&receipt.acl==candidate_acl,"mounted raw replacement candidate identity/ACL differs");
  let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let bound_ok:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_replacement_intent WHERE scope=?1 AND target=?2 COLLATE BINARY AND op=?3 AND phase=-1 AND reserved_b3=?4 AND bound IS NOT NULL AND receipt IS NULL)",
   params![self.scope,prior.target,admission.op(),admission.reservation_b3()],|r|r.get(0))?;
  ensure!(bound_ok,"mounted raw replacement native candidate not durably bound");
  ensure!(self.current_mounted_basis(&tx,&prior.target,logical)?==*prior,"mounted raw replacement prior basis changed");
  let guard=prior.target.to_lowercase();
  ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent WHERE scope=?1 AND target_guard=?2 AND phase NOT IN(4,5))",params![self.scope,guard],|r|r.get::<_,bool>(0))?,"mounted raw replacement target already pending");
  tx.execute("INSERT INTO local_ingress_intent(op,scope,root_id,parent_id,target,target_guard,stage,stage_guard,native,len,b3,phase,retained_mount_source,mount_logical,mount_recipe,mount_recipe_version,mount_replacement_op,mount_replacement_b3,mount_prior_op,mount_prior_native,mount_prepared_native,mount_prepared_stage,mount_prepared_guard,mount_quarantine_stage,mount_quarantine_guard,mount_raw_same_inode,mount_candidate_acl)
   VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL,NULL,1,1,?10,?11,2,?12,?13,?14,?15,?9,?7,?8,?16,?17,1,?18)",
   params![session_op,self.scope,self.root_id,parent_id,prior.target,guard,stage_rel,stage_rel.to_lowercase(),candidate_native,logical,recipe,admission.op(),admission.reservation_b3(),prior.op,prior.wire_native,quarantine_rel,quarantine_rel.to_lowercase(),candidate_acl])?;
  tx.execute("INSERT INTO local_ingress_owned_receipt VALUES(?1,?2,?3,?4,?5,?6)",
   params![session_op,self.scope,receipt.native,receipt.root_full,receipt.parent_full,receipt.acl])?;
  tx.commit()?;Ok(())
 }
 pub(crate) fn seal_mounted_raw_replacement(&self,session_op:&str,candidate_native:&str,replacement_op:&str,replacement_b3:&str,len:u64,b3:&str)->Result<()>{
  ensure!(cloudsync_base::model::valid_hash(b3),"mounted raw replacement seal digest invalid");
  self.cas("UPDATE local_ingress_intent SET phase=2,len=?5,b3=?6,mount_prepared_codec='plain',mount_prepared_len=?5,mount_prepared_b3=?6
   WHERE scope=?1 AND op=?2 AND native=?3 AND phase=1 AND retained_mount_source=1 AND mount_raw_same_inode=1
    AND mount_replacement_op=?4 AND mount_replacement_b3=?7 AND mount_prepared_native=?3
    AND mount_prepared_codec IS NULL AND mount_projection IS NULL
    AND EXISTS(SELECT 1 FROM native_replacement_intent r WHERE r.scope=local_ingress_intent.scope AND r.op=?4 AND r.target=local_ingress_intent.target AND r.phase=0 AND r.reserved_b3=?7 AND r.bound IS NOT NULL)",
   params![self.scope,session_op,candidate_native,replacement_op,len,b3,replacement_b3])
 }
 /// Independent, auditable raw same-inode projection. Explicitly requires
 /// actual.wire_native() == candidate_native, != prior.wire_native, plain
 /// codec, and identical logical/stored extent and BLAKE3. Idempotent if
 /// already projected with the exact same digest.
 pub(crate) fn project_mounted_raw_replacement(&self,session_op:&str,candidate_native:&str,len:u64,b3:&str,
  prior:&MountedPublishedBasis,actual:&cloudsync_base::native_replacement::NativeStandaloneWireReceipt)->Result<String>{
  ensure!(actual.scope()==self.scope&&actual.target()==prior.target&&actual.prior_native()==prior.wire_native
   &&actual.prior_wire_len()==prior.wire_len&&actual.prior_wire_b3()==prior.wire_b3
   &&actual.wire_native()==candidate_native&&actual.wire_native()!=prior.wire_native
   &&actual.wire_len()==len&&actual.wire_b3()==b3&&cloudsync_base::model::valid_hash(b3),
   "mounted raw same-inode replacement receipt differs");
  let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let receipt_ok:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM native_replacement_intent WHERE scope=?1 AND op=?2 AND target=?3 AND phase IN(7,8) AND receipt_b3=?4)",
   params![self.scope,actual.op(),actual.target(),actual.receipt_b3()],|r|r.get(0))?;
  ensure!(receipt_ok,"mounted raw replacement native terminal receipt unavailable");
  let source:(String,String,Option<String>,Option<String>)=tx.query_row(
   "SELECT mount_logical,mount_recipe,mount_projection,mount_prior_op FROM local_ingress_intent
    WHERE scope=?1 AND op=?2 AND native=?3 AND len=?4 AND b3=?5 AND root_id=?6 AND target=?7
      AND mount_replacement_op=?8 AND mount_prior_native=?9 AND phase IN(2,4) AND retained_mount_source=1 AND mount_raw_same_inode=1
      AND mount_prepared_native=?3 AND mount_prepared_len=?4 AND mount_prepared_b3=?5 AND mount_prepared_codec='plain'
      AND EXISTS(SELECT 1 FROM native_replacement_intent r WHERE r.scope=local_ingress_intent.scope AND r.op=local_ingress_intent.mount_replacement_op AND r.target=local_ingress_intent.target AND r.reserved_b3=local_ingress_intent.mount_replacement_b3)",
   params![self.scope,session_op,candidate_native,len,b3,self.root_id,actual.target(),actual.op(),actual.prior_native()],
   |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).context("mounted raw replacement binding differs")?;
  ensure!(source.0==prior.logical&&source.3.as_deref()==Some(prior.op.as_str())&&cloudsync_base::model::valid_hash(&source.1),"mounted raw replacement logical/prior binding differs");
  let digest=blake3::hash(&serde_json::to_vec(&("mounted-native-raw-replacement-projection-v1",&self.scope,session_op,&prior.op,&source.0,&source.1,candidate_native,len,b3,actual.op(),actual.receipt_b3(),"plain"))?).to_hex().to_string();
  if let Some(existing)=source.2{
   ensure!(existing==digest,"mounted raw replacement projection retry differs");
   let matches:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent WHERE scope=?1 AND op=?2 AND phase=4 AND mount_current=1 AND mount_raw_same_inode=1 AND mount_final_native=?3 AND mount_final_len=?4 AND mount_final_b3=?5 AND mount_final_codec='plain' AND mount_result_receipt=?6)",
    params![self.scope,session_op,candidate_native,len,b3,actual.receipt_b3()],|r|r.get(0))?;
   ensure!(matches,"mounted existing raw projection receipt differs");
   tx.commit()?;return Ok(digest)
  }
  ensure!(self.current_mounted_basis(&tx,&prior.target,&prior.logical)?==*prior,"mounted raw replacement prior projection changed");
  ensure!(tx.execute("UPDATE local_ingress_intent SET mount_current=0 WHERE scope=?1 AND op=?2 AND target=?3 AND retained_mount_source=1",params![self.scope,prior.op,prior.target])?==1,"mounted old current projection absent");
  ensure!(tx.execute("UPDATE local_ingress_intent SET phase=4,mount_current=1,mount_final_native=?3,mount_final_len=?4,mount_final_b3=?5,mount_final_codec='plain',mount_result_receipt=?6,mount_projection=?7
   WHERE scope=?1 AND op=?2 AND phase=2 AND mount_raw_same_inode=1 AND mount_projection IS NULL",
   params![self.scope,session_op,candidate_native,len,b3,actual.receipt_b3(),digest])?==1,"mounted raw replacement projection CAS failed");
  tx.commit()?;Ok(digest)
 }
 pub(crate) fn load_mounted_raw_replacement(&self,target:&str,logical:&str,session_op:&str)->Result<MountedRawReplacementRecord>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  c.query_row("SELECT i.op,i.target,i.mount_logical,i.mount_recipe,i.mount_replacement_op,i.mount_replacement_b3,i.mount_prior_op,i.mount_prior_native,i.native,i.mount_candidate_acl,i.phase,i.len,i.b3
   FROM local_ingress_intent i JOIN local_ingress_owned_receipt o ON o.op=i.op AND o.scope=i.scope AND o.native=i.native
   WHERE i.scope=?1 AND i.root_id=?2 AND i.target=?3 AND i.mount_logical=?4 AND i.op=?5 AND i.retained_mount_source=1 AND i.mount_raw_same_inode=1",
   params![self.scope,self.root_id,target,logical,session_op],
   |r|Ok(MountedRawReplacementRecord{
    op:r.get(0)?,target:r.get(1)?,logical:r.get(2)?,recipe:r.get(3)?,
    replacement_op:r.get(4)?,replacement_b3:r.get(5)?,prior_op:r.get(6)?,prior_native:r.get(7)?,
    candidate_native:r.get(8)?,candidate_acl:r.get(9)?,phase:r.get(10)?,len:r.get(11)?,b3:r.get(12)?,
   })).optional()?.context("mounted raw replacement binding absent; retain")
 }
 pub fn mounted_session_mode(&self,target:&str,op:&str)->Result<MountedSessionMode>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let raw_same_inode:bool=c.query_row("SELECT mount_raw_same_inode FROM local_ingress_intent WHERE scope=?1 AND root_id=?2 AND target=?3 AND op=?4 AND retained_mount_source=1",
   params![self.scope,self.root_id,target,op],|r|r.get(0)).optional()?.context("mounted session absent")?;
  Ok(if raw_same_inode{MountedSessionMode::TruncateExistingRaw}else{MountedSessionMode::Fresh})
 }
 pub fn mounted_raw_replacement_status(&self,target:&str,op:&str)->Result<MountedSourceStatus>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  type RawStatusRow=(i64,Option<u64>,Option<String>,Option<String>,bool,Option<String>,Option<String>,Option<i64>,Option<String>,Option<String>);
  let row:RawStatusRow=c.query_row(
   "SELECT i.phase,i.len,i.b3,i.native,i.mount_current,i.mount_result_receipt,i.mount_projection,r.phase,r.receipt_b3,r.projection
    FROM local_ingress_intent i LEFT JOIN native_replacement_intent r
      ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target AND r.reserved_b3=i.mount_replacement_b3
    WHERE i.scope=?1 AND i.root_id=?2 AND i.target=?3 AND i.op=?4 AND i.retained_mount_source=1 AND i.mount_raw_same_inode=1",
   params![self.scope,self.root_id,target,op],
   |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?)))
   .optional()?.context("mounted raw replacement absent from selected scope and exact target")?;
  let (phase,len,b3,native,current,res_receipt,res_proj,n_phase,n_receipt,n_proj)=row;
  if native.as_ref().is_none_or(|id|id.is_empty()){return Ok(MountedSourceStatus::Hold)}
  if phase==CREATED&&n_phase==Some(-1)&&len.is_none()&&b3.is_none(){return Ok(MountedSourceStatus::Writable)}
  let Some(logical_len)=len else{return Ok(MountedSourceStatus::Hold)};
  if b3.as_ref().is_none_or(|b|!cloudsync_base::model::valid_hash(b)){return Ok(MountedSourceStatus::Hold)}
  if phase==SEALED&&n_phase==Some(0){return Ok(MountedSourceStatus::SealedRetry{logical_len})}
  if matches!(phase,SEALED|COMMITTED)&&n_phase==Some(7)&&n_receipt.is_some(){
   return Ok(MountedSourceStatus::ProjectionPending{logical_len})
  }
  if phase==COMMITTED&&n_phase==Some(8)&&current&&n_receipt.is_some()&&n_receipt==res_receipt&&n_proj.is_some()&&n_proj==res_proj{
   return Ok(MountedSourceStatus::Committed{logical_len})
  }
  Ok(MountedSourceStatus::Hold)
 }
 fn replacement_source_projected(&self,op:&str,native:&str)->Result<bool>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent i JOIN native_replacement_intent r ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target
   WHERE i.scope=?1 AND i.op=?2 AND i.native=?3 AND i.mount_final_native!=i.native AND i.mount_projection IS NOT NULL
     AND r.phase=8 AND r.reserved_b3=i.mount_replacement_b3 AND r.receipt_b3=i.mount_result_receipt AND r.projection=i.mount_projection)",params![self.scope,op,native],|r|r.get(0))?)
 }
 /// Raw logical source is still a distinct inode. Only its exact positive
 /// native projected result allows disposal, never an unprojected new wire
 /// or unknown abandoned replacement. No-op handoff uses separate proof.
 pub(crate) fn arm_projected_replacement_source_cleanup(&self,op:&str,native:&str)->Result<()>{
  self.cas("UPDATE local_ingress_intent SET phase=6 WHERE scope=?1 AND op=?2 AND native=?3 AND retained_mount_source=1 AND phase IN(2,6)
    AND mount_replacement_op IS NOT NULL AND mount_final_native!=native AND mount_projection IS NOT NULL
    AND EXISTS(SELECT 1 FROM native_replacement_intent r WHERE r.scope=local_ingress_intent.scope AND r.op=local_ingress_intent.mount_replacement_op
     AND r.target=local_ingress_intent.target AND r.phase=8 AND r.reserved_b3=local_ingress_intent.mount_replacement_b3 AND r.receipt_b3=local_ingress_intent.mount_result_receipt AND r.projection=local_ingress_intent.mount_projection)",params![self.scope,op,native])
 }

 /// Bind actual caller-resolved logical name and effective nonsecret recipe
 /// digest immediately after the positive native create, before any write
 /// can be acknowledged to the mounted application.
 /// Legacy fixture/explicit v1 compatibility binding. New mounted RPC
 /// uses bind_mounted_recipe_versioned with KeyedV2 only.
 pub(crate) fn bind_mounted_recipe(&self,target:&str,op:&str,logical:&str,recipe:&str)->Result<()>{
  self.bind_mounted_recipe_versioned(target,op,logical,recipe,MountedRecipeVersion::LegacyV1)
 }
 pub fn bind_mounted_recipe_versioned(&self,target:&str,op:&str,logical:&str,recipe:&str,version:MountedRecipeVersion)->Result<()>{
  ensure!(!logical.is_empty()&&cloudsync_base::model::valid_hash(recipe),"mounted recipe/logical binding invalid");
  self.cas("UPDATE local_ingress_intent SET mount_logical=?4,mount_recipe=?5,mount_recipe_version=?6 WHERE op=?1 AND scope=?2 AND target=?3 AND retained_mount_source=1 AND phase=1 AND native IS NOT NULL AND mount_logical IS NULL AND mount_recipe IS NULL AND mount_recipe_version IS NULL AND successor IS NULL
   AND EXISTS(SELECT 1 FROM local_ingress_owned_receipt o WHERE o.op=local_ingress_intent.op AND o.scope=local_ingress_intent.scope AND o.native=local_ingress_intent.native)",params![op,self.scope,target,logical,recipe,version as i64])
 }
 /// Existing exact durable created owner receipt and recipe; absence is HOLD.
 /// NULL version is legacy only with positive v1 fields and ownership, not a
 /// wildcard. The subsequent native resume/commit proofs are unchanged.
 pub fn mounted_recipe_binding(&self,target:&str,op:&str,logical:&str)->Result<(MountedRecipeVersion,String)>{
  ensure!(!logical.is_empty(),"mounted logical binding invalid");
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let row:Option<(Option<i64>,String)>=c.query_row("SELECT i.mount_recipe_version,i.mount_recipe FROM local_ingress_intent i
   JOIN local_ingress_owned_receipt o ON o.op=i.op AND o.scope=i.scope AND o.native=i.native
   WHERE i.op=?1 AND i.scope=?2 AND i.root_id=?3 AND i.target=?4 AND i.retained_mount_source=1 AND i.mount_logical=?5 AND i.mount_recipe IS NOT NULL
   AND length(o.root_full)>0 AND length(o.parent_full)>0 AND length(o.acl)>0",params![op,self.scope,self.root_id,target,logical],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
  let (version,recipe)=row.context("mounted exact recipe or created owner receipt absent; retain")?;
  ensure!(cloudsync_base::model::valid_hash(&recipe),"malformed retained mounted recipe; retain");
  Ok((MountedRecipeVersion::from_stored(version)?,recipe))
 }
 pub(crate) fn require_mounted_recipe(&self,target:&str,op:&str,logical:&str,recipe:&str)->Result<()>{
  self.require_mounted_recipe_versioned(target,op,logical,recipe,MountedRecipeVersion::LegacyV1)
 }
 pub(crate) fn require_mounted_recipe_versioned(&self,target:&str,op:&str,logical:&str,recipe:&str,version:MountedRecipeVersion)->Result<()>{
  let (actual_version,actual_recipe)=self.mounted_recipe_binding(target,op,logical)?;
  ensure!(actual_version==version&&actual_recipe==recipe,"mounted logical mapping or effective recipe changed; exact retained source held");Ok(())
 }
 /// Bounded existing recovery index, no enumeration of user directories or
 /// arbitrary staging filenames. Unknown recipe rows remain visible as HOLD.
 pub fn mounted_pending_names(&self,limit:usize)->Result<Vec<(String,String,Option<String>)>>{
  ensure!((1..=256).contains(&limit),"mounted pending limit invalid");
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let has_replacement:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='native_replacement_intent')",[],|r|r.get(0))?;
  let sql=if has_replacement{
   "SELECT i.op,i.target,i.mount_logical FROM local_ingress_intent i
    LEFT JOIN native_replacement_intent r ON r.scope=i.scope AND r.op=i.mount_replacement_op AND r.target=i.target
    WHERE i.scope=?1 AND i.retained_mount_source=1 AND (i.phase NOT IN(4,5) OR (i.mount_raw_same_inode=1 AND i.phase=4 AND r.phase=7)) LIMIT ?2"
  }else{
   "SELECT op,target,mount_logical FROM local_ingress_intent WHERE scope=?1 AND retained_mount_source=1 AND phase NOT IN(4,5) LIMIT ?2"
  };
  let mut q=c.prepare(sql)?;
  let mut rows=q.query(params![self.scope,(limit+1)as u64])?;let mut out=Vec::new();
  while let Some(r)=rows.next()?{ensure!(out.len()<limit,"too many retained mounted sources; explicit recovery required");out.push((r.get(0)?,r.get(1)?,r.get(2)?));}
  Ok(out)
 }

 /// An exact logical target can have at most one retained unpublished
 /// mounted source. This indexed lookup conveys an opaque operation ID,
 /// never a filesystem pathname, and never substitutes for native resume.
 pub fn pending_mounted_op(&self,target:&str)->Result<Option<String>>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  let mut q=c.prepare("SELECT op,target FROM local_ingress_intent WHERE scope=?1 AND target_guard=?2 AND retained_mount_source=1 AND phase NOT IN(4,5) LIMIT 2")?;
  let mut rows=q.query(params![self.scope,target.to_lowercase()])?;
  let Some(row)=rows.next()? else{return Ok(None)};
  let op:String=row.get(0)?;let actual:String=row.get(1)?;
  ensure!(actual==target&&rows.next()?.is_none(),"mounted source spelling or pending operation ambiguous");Ok(Some(op))
 }
 /// Existing durable outcome only. A positive COMMITTED receipt means the
 /// exact operation completed once, not that a later external reader still
 /// sees those bytes. In particular an armed phase is never replayable.
 pub fn mounted_source_status(&self,target:&str,op:&str)->Result<MountedSourceStatus>{
  let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
  type StatusRow=(i64,Option<u64>,Option<String>,Option<String>,Option<String>,Option<i64>,Option<u64>,Option<String>,Option<String>);
  let row:StatusRow=c.query_row("SELECT i.phase,i.len,i.b3,i.native,i.successor,s.phase,s.len,s.b3,s.native
   FROM local_ingress_intent i LEFT JOIN local_ingress_intent s ON s.op=i.successor AND s.scope=i.scope AND s.root_id=i.root_id AND s.parent_id=i.parent_id AND s.target=i.target
   WHERE i.scope=?1 AND i.root_id=?2 AND i.target=?3 AND i.op=?4 AND i.retained_mount_source=1 AND i.mount_replacement_op IS NULL",
   params![self.scope,self.root_id,target,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?)))
   .optional()?.context("mounted operation absent from selected scope and exact target")?;
  let (phase,len,b3,native,successor,successor_phase,wire_len,wire_b3,wire_native)=row;
  if native.as_ref().is_none_or(|id|id.is_empty()){return Ok(MountedSourceStatus::Hold)}
  if phase==CREATED&&len.is_none()&&b3.is_none()&&successor.is_none(){return Ok(MountedSourceStatus::Writable)}
  let Some(logical_len)=len else{return Ok(MountedSourceStatus::Hold)};
  if b3.as_ref().is_none_or(|b|!cloudsync_base::model::valid_hash(b)){return Ok(MountedSourceStatus::Hold)}
  if phase==COMMITTED&&successor.is_none(){return Ok(MountedSourceStatus::Committed{logical_len})}
  if phase==SEALED&&successor.is_none(){return Ok(MountedSourceStatus::SealedRetry{logical_len})}
  if phase==SEALED&&successor.is_some()&&successor_phase==Some(ABANDONED){return Ok(MountedSourceStatus::SealedRetry{logical_len})}
  if matches!(phase,SEALED|CLEANUP_ARMED|ABANDONED)&&successor.is_some()&&successor_phase==Some(COMMITTED)
    &&wire_len.is_some()&&wire_b3.as_ref().is_some_and(|b|cloudsync_base::model::valid_hash(b))
    &&wire_native.as_ref().is_some_and(|id|!id.is_empty()&&Some(id)!=native.as_ref()){
   return Ok(MountedSourceStatus::Committed{logical_len})
  }
  Ok(MountedSourceStatus::Hold)
 }
 pub(crate) fn seal(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET len=?4,b3=?5,phase=2 WHERE op=?1 AND scope=?2 AND phase=1 AND native=?3",params![op,self.scope,native,len,b3])}
 pub(crate) fn arm(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=3 WHERE op=?1 AND scope=?2 AND phase=2 AND native=?3 AND len=?4 AND b3=?5 AND successor IS NULL AND mount_replacement_op IS NULL",params![op,self.scope,native,len,b3])}
 pub(crate) fn commit(&self,op:&str,native:&str,len:u64,b3:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=4 WHERE op=?1 AND scope=?2 AND phase=3 AND native=?3 AND len=?4 AND b3=?5",params![op,self.scope,native,len,b3])}
 /// Local caller positively knows the held native stage has never published
 /// (or a typed syscall rejection). Recovery never assumes that from phase 3.
 pub(crate) fn arm_cleanup_known_unpublished(&self,op:&str,native:&str,rejected_dispatch:bool)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=6 WHERE op=?1 AND scope=?2 AND native=?3 AND (phase IN (1,2,6) OR (phase=3 AND ?4)) AND (successor IS NULL OR EXISTS(SELECT 1 FROM local_ingress_intent s WHERE s.op=local_ingress_intent.successor AND s.scope=local_ingress_intent.scope AND s.target=local_ingress_intent.target AND s.root_id=local_ingress_intent.root_id AND s.parent_id=local_ingress_intent.parent_id AND s.phase IN(4,5))) AND (retained_mount_source=0 OR EXISTS(SELECT 1 FROM local_ingress_intent s WHERE s.op=local_ingress_intent.successor AND s.scope=local_ingress_intent.scope AND s.target=local_ingress_intent.target AND s.root_id=local_ingress_intent.root_id AND s.parent_id=local_ingress_intent.parent_id AND s.phase=4))",params![op,self.scope,native,rejected_dispatch])}
 pub(crate) fn cleanup_done(&self,op:&str,native:&str)->Result<()>{self.cas("UPDATE local_ingress_intent SET phase=5 WHERE op=?1 AND scope=?2 AND native=?3 AND phase=6",params![op,self.scope,native])}
 pub(crate) fn cancel_uncreated(&self,op:&str,stage:&str)->Result<()>{ensure!(!present(&cloudsync_store::remote_store::local_path(&self.root,stage)?)?,"uncreated stage occupied; intent held");self.cas("UPDATE local_ingress_intent SET phase=5 WHERE op=?1 AND scope=?2 AND phase=0 AND stage=?3",params![op,self.scope,stage])}
 fn cas(&self,sql:&str,args:impl rusqlite::Params)->Result<()>{let mut c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;ensure!(tx.execute(sql,args)?==1,"raw ingress durable phase/receipt mismatch");tx.commit()?;Ok(())}
 pub fn owns_exact_pending(&self,relative:&str)->Result<bool>{
   let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let native:Option<String>=c.query_row("SELECT native FROM local_ingress_intent WHERE scope=?1 AND stage_guard=?2 AND phase IN(1,2,3,6) AND native IS NOT NULL",params![self.scope,relative.to_lowercase()],|r|r.get(0)).optional()?;drop(c);
   let native=if let Some(native)=native{native}else{
    if !cloudsync_base::native_replacement::is_target_parent_candidate_name(Path::new(relative)){return Ok(false)}
    let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let guard=relative.to_lowercase();
    let match_stage:Option<(String,String)>=c.query_row("SELECT mount_prepared_stage,mount_prepared_native FROM local_ingress_intent WHERE scope=?1 AND mount_prepared_guard=?2 AND phase IN(1,2,6) AND mount_prepared_stage IS NOT NULL",params![self.scope,guard],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
    let matched=if match_stage.is_some(){match_stage}else{c.query_row("SELECT mount_quarantine_stage,mount_prior_native FROM local_ingress_intent WHERE scope=?1 AND mount_quarantine_guard=?2 AND phase IN(1,2,6) AND mount_quarantine_stage IS NOT NULL",params![self.scope,guard],|r|Ok((r.get(0)?,r.get(1)?))).optional()?};
    let Some((exact,native))=matched else{return Ok(false)};
    ensure!(exact==relative,"replacement candidate path spelling differs");native
   };let path=cloudsync_store::remote_store::local_path(&self.root,relative)?;if !present(&path)?{return Ok(false)}
   self.verify_root(&self.root)?;Ok(same_native(&open_attributes(&path)?,&native)?)
 }
 /// Exact single create-only terminal readback in a caller-authenticated
 /// operation scope. A missing row permits no adoption of an existing target.
 /// Mounted/transform successors and unknown rows are separate actors.
 pub fn inspect_single_publication(&self,root:&Path,target:&str,len:u64,b3:&str)->Result<Option<ConfirmedIngress>>{
  self.verify_root(root)?;
  ensure!(cloudsync_base::model::valid_hash(b3),"ingress expected content digest invalid");
  struct TerminalRow{op:String,root_id:String,parent_id:String,target:String,stage:String,phase:i64,native:Option<String>,len:Option<u64>,b3:Option<String>,successor:Option<String>,retained_mount_source:bool,mount_pristine:bool}
  let rows={let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
   let mut q=c.prepare("SELECT op,root_id,parent_id,target,stage,phase,native,len,b3,successor,retained_mount_source,(mount_current=0 AND mount_logical IS NULL AND mount_recipe IS NULL AND mount_recipe_version IS NULL AND mount_replacement_op IS NULL AND mount_replacement_b3 IS NULL AND mount_prior_native IS NULL AND mount_prior_op IS NULL AND mount_final_native IS NULL AND mount_final_len IS NULL AND mount_final_b3 IS NULL AND mount_final_codec IS NULL AND mount_result_receipt IS NULL AND mount_projection IS NULL AND mount_prepared_codec IS NULL AND mount_prepared_native IS NULL AND mount_prepared_len IS NULL AND mount_prepared_b3 IS NULL AND mount_prepared_stage IS NULL AND mount_prepared_guard IS NULL AND mount_quarantine_stage IS NULL AND mount_quarantine_guard IS NULL AND mount_raw_same_inode=0 AND mount_candidate_acl IS NULL) FROM local_ingress_intent WHERE scope=?1 LIMIT 2")?;
   let rows=q.query_map([&self.scope],|r|Ok(TerminalRow{op:r.get(0)?,root_id:r.get(1)?,parent_id:r.get(2)?,target:r.get(3)?,stage:r.get(4)?,phase:r.get(5)?,native:r.get(6)?,len:r.get(7)?,b3:r.get(8)?,successor:r.get(9)?,retained_mount_source:r.get(10)?,mount_pristine:r.get(11)?}))?;
   rows.collect::<rusqlite::Result<Vec<_>>>()?};
  let path=cloudsync_store::remote_store::local_path(&self.root,target)?;
  let Some(row)=rows.first() else{ensure!(!present(&path)?,"ingress target occupied without exact receipt");return Ok(None)};
  ensure!(rows.len()==1&&row.phase==COMMITTED&&row.root_id==self.root_id&&row.target==target&&row.len==Some(len)&&row.b3.as_deref()==Some(b3)&&row.successor.is_none()&&!row.retained_mount_source&&row.mount_pristine,"ingress scope has no exact single terminal create-only publication; HOLD");
  let native=row.native.as_deref().context("ingress terminal native receipt absent")?;
  let ownership=self.owned_receipt(&row.op,native,&row.stage)?;
  let stage=cloudsync_store::remote_store::local_path(&self.root,&row.stage)?;
  ensure!(stage.parent()==path.parent()&&!present(&stage)?,"ingress terminal stage namespace differs");
  let (_,parents)=cloudsync_store::remote_store::direct_local_path_lease(&self.root,target)?.context("ingress terminal parent absent")?;
  let(root_full,parent_full)=self.held_directory_ids(&path,&parents)?;
  ensure!(root_full==ownership.root_full&&parent_full==ownership.parent_full&&cloudsync_base::model::ordinary_handle_identity(parents.last().context("ingress terminal held parent")?,true)?==row.parent_id,"ingress terminal parent changed");
  let source=cloudsync_transfer_io::source::StableSource::open(&path)?;
  let file=source.open_reader()?;
  ensure!(same_native(&file,native)?&&security::acl_fingerprint_handle(&file)?==ownership.acl,"ingress terminal target is a different native instance or ACL");
  security::locked_path_matches(&file,&path)?;
  drop(parents);
  source.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(len,blake3::Hash::from_hex(b3)?))?;
  let (_,parents)=cloudsync_store::remote_store::direct_local_path_lease(&self.root,target)?.context("ingress terminal parent changed after content verification")?;
  let(root_full,parent_full)=self.held_directory_ids(&path,&parents)?;
  ensure!(root_full==ownership.root_full&&parent_full==ownership.parent_full&&security::acl_fingerprint_handle(&file)?==ownership.acl&&!present(&stage)?,"ingress terminal owner or stage changed");
  source.verify_unchanged()?;security::locked_path_matches(&file,&path)?;
  Ok(Some(ConfirmedIngress{native:native.to_owned(),source}))
 }
 fn recover(&self)->Result<()>{
  let rows=(||->Result<Vec<Row>>{let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());let mut q=c.prepare("SELECT op,root_id,parent_id,target,stage,phase,native,len,b3,successor,retained_mount_source,mount_replacement_op,mount_raw_same_inode FROM local_ingress_intent WHERE scope=?1 AND phase NOT IN(4,5) ORDER BY successor IS NOT NULL,op")?;let it=q.query_map([&self.scope],|r|Ok(Row{op:r.get(0)?,root_id:r.get(1)?,parent_id:r.get(2)?,target:r.get(3)?,stage:r.get(4)?,phase:r.get(5)?,native:r.get(6)?,len:r.get(7)?,b3:r.get(8)?,successor:r.get(9)?,retained_mount_source:r.get(10)?,replacement:r.get(11)?,raw_same_inode:r.get(12)?}))?;Ok(it.collect::<rusqlite::Result<_>>()?)})();
  for row in rows?{if let Err(e)=self.recover_one(&row){eprintln!("raw ingress {} retained for verification: {e:#}",row.op);}}Ok(())
 }
 fn recover_one(&self,row:&Row)->Result<()>{
  self.verify_root(&self.root)?;ensure!(row.root_id==self.root_id,"raw ingress old root generation held");
  if row.raw_same_inode{anyhow::bail!("retained mounted raw replacement awaits explicit owned recovery")}
  let target=cloudsync_store::remote_store::local_path(&self.root,&row.target)?;let stage=cloudsync_store::remote_store::local_path(&self.root,&row.stage)?;ensure!(stage.parent()==target.parent(),"raw ingress saved parent mismatch");
  let parent=target.parent().context("raw ingress parent")?;ensure!(security::identity(parent,true)?==row.parent_id,"raw ingress old parent held");
  // Before CREATE_NEW a live caller may have reserved an intent but not yet
  // opened a stage. Absence is not evidence that another owner is gone.
  // Only that original caller can cancel a known-uncreated attempt.
  if row.phase==RESERVED {anyhow::bail!("raw ingress reserve without native receipt held; original owner may still be active")}
  if let Some(successor)=&row.successor{
   let c=self.conn.lock().unwrap_or_else(|e|e.into_inner());
   let settled:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM local_ingress_intent WHERE op=?1 AND scope=?2 AND target=?3 AND root_id=?4 AND parent_id=?5 AND (phase=4 OR (phase=5 AND NOT ?6)))",params![successor,self.scope,row.target,row.root_id,row.parent_id,row.retained_mount_source],|r|r.get(0))?;
   ensure!(settled&&matches!(row.phase,SEALED|CLEANUP_ARMED),"transformed ingress final outcome unresolved; retain logical source");
  }
  let native=row.native.as_deref().context("raw ingress native receipt missing")?;
  if row.phase==ARMED{
   ensure!(!present(&stage)?&&present(&target)?,"raw ingress armed outcome unknown; preserve candidates");
   let len=row.len.context("raw ingress sealed length missing")?;let b3=row.b3.as_deref().context("raw ingress sealed digest missing")?;
   let source=cloudsync_transfer_io::source::StableSource::open(&target)?;let reader=source.open_reader()?;ensure!(same_native(&reader,native)?,"raw ingress final is a different native instance");
   let expected=cloudsync_transfer_io::source::ContentDigest::new(len,blake3::Hash::from_hex(b3)?);source.verify_no_body_content(expected)?;ensure!(!present(&stage)?,"raw ingress stage reappeared");return self.commit(&row.op,native,len,b3)
  }
  // Phase ARMED can only settle via actual positive native destination proof
  // above. A retained acknowledged source without a committed successor is
  // never a cleanup candidate; its exact receipt remains available for a
  // qualified explicit resume, not inferred from its filename.
  let projected_replacement=if row.replacement.is_some(){self.replacement_source_projected(&row.op,native)?}else{false};
  ensure!(!row.retained_mount_source||row.successor.is_some()||projected_replacement,"retained mounted source awaits qualified resume");
  let ownership=self.owned_receipt(&row.op,native,&row.stage)?;
  if row.phase==CLEANUP_ARMED&&!present(&stage)?{
   let(_,parents)=cloudsync_store::remote_store::direct_local_path_lease(&self.root,&row.stage)?.context("raw ingress cleanup parent missing")?;
   let(root_full,parent_full)=self.held_directory_ids(&stage,&parents)?;
   ensure!(root_full==ownership.root_full&&parent_full==ownership.parent_full&&!present(&stage)?,"raw ingress cleanup absence generation unknown");
   drop(parents);return self.cleanup_done(&row.op,native)
  }
  ensure!(matches!(row.phase,CREATED|SEALED|CLEANUP_ARMED)&&present(&stage)?,"raw ingress candidate missing or unqualified");
  // Open only the exact unpublished stage, not user destination/source. An
  // already-live writer/other instance refuses this owned stage handle.
  let mut owned=security::open_move_locked(&stage,false)?;ensure!(same_native(&owned,native)?&&security::acl_fingerprint_handle(&owned)?==ownership.acl,"raw ingress stage identity or ACL differs; do not delete");security::locked_path_matches(&owned,&stage)?;
  if let(Some(len),Some(b3))=(row.len,row.b3.as_deref()){let actual=cloudsync_base::ordinary_file::copy_checked(&mut owned,&mut std::io::sink(),len)?;ensure!(actual.digest==b3,"raw ingress sealed candidate differs");}
  {let(_,parents)=cloudsync_store::remote_store::direct_local_path_lease(&self.root,&row.stage)?.context("raw ingress cleanup parent missing")?;let(root_full,parent_full)=self.held_directory_ids(&stage,&parents)?;ensure!(root_full==ownership.root_full&&parent_full==ownership.parent_full,"raw ingress cleanup ownership scope differs");security::locked_path_matches(&owned,&stage)?;}
  if projected_replacement{self.arm_projected_replacement_source_cleanup(&row.op,native)?;}else{self.arm_cleanup_known_unpublished(&row.op,native,false)?;}
  let(_,parents)=cloudsync_store::remote_store::direct_local_path_lease(&self.root,&row.stage)?.context("raw ingress cleanup parent missing")?;
  let(root_full,parent_full)=self.held_directory_ids(&stage,&parents)?;ensure!(root_full==ownership.root_full&&parent_full==ownership.parent_full&&cloudsync_base::model::ordinary_handle_identity(parents.last().context("raw ingress cleanup parent")?,true)?==row.parent_id&&same_native(&owned,native)?&&security::acl_fingerprint_handle(&owned)?==ownership.acl,"raw ingress cleanup generation changed");security::locked_path_matches(&owned,&stage)?;
  security::delete_locked(&owned)?;drop(owned);drop(parents);ensure!(!present(&stage)?,"raw ingress cleanup result unknown");self.cleanup_done(&row.op,native)
 }
}
fn open_attributes(path:&Path)->Result<File>{use std::os::windows::fs::OpenOptionsExt;use windows_sys::Win32::Storage::FileSystem::{FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};Ok(std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?)}


#[cfg(test)] mod tests{
 use super::*;use std::io::Write;
 fn setup()->Result<(tempfile::TempDir,PathBuf,PathBuf,String)>{let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("metadata");std::fs::create_dir(&root)?;std::fs::create_dir(&state)?;let scope=blake3::hash(b"synthetic raw ingress authority").to_hex().to_string();Ok((d,root,state,scope))}
 fn record_created(j:&RawJournal,op:&str,f:&File)->Result<()>{let(path,parents)=cloudsync_store::remote_store::direct_local_path_lease(&j.root,"stage")?.context("fixture stage parent")?;let receipt=j.capture_created("stage",&path,f,&parents)?;drop(parents);j.created(op,&receipt)}
 fn phase(j:&RawJournal,op:&str)->Result<i64>{Ok(j.conn.lock().unwrap().query_row("SELECT phase FROM local_ingress_intent WHERE op=?1",[op],|r|r.get(0))?)}
 #[test]fn real_restart_only_exact_unpublished_native_cleanup()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=j.reserve(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;let native=cloudsync_store::remote_store::direct_local_file_id(&f)?;record_created(&j,&op,&f)?;f.writer().write_all(b"partial")?;f.sync_all()?;assert!(j.owns_exact_pending("stage")?);drop(f);drop(j);
  std::fs::write(root.join("target"),b"unrelated target")?;let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,ABANDONED);assert!(!root.join("stage").exists());assert_eq!(std::fs::read(root.join("target"))?,b"unrelated target");Ok(())
 }
 #[test]fn real_restart_armed_final_native_readback_reconciles_without_retry()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;let op=j.reserve(&root,"target","stage",&parent)?;
  let f=security::open_move_io(&root.join("stage"),true)?;let native=cloudsync_store::remote_store::direct_local_file_id(&f)?;record_created(&j,&op,&f)?;f.writer().write_all(b"owned body")?;f.sync_all()?;let h=blake3::hash(b"owned body").to_hex().to_string();j.seal(&op,&native,10,&h)?;j.arm(&op,&native,10,&h)?;security::rename_locked(&f,&root.join("target"))?;drop(f);drop(j);
  let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,COMMITTED);assert!(!root.join("stage").exists());assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&File::open(root.join("target"))?)?,native);assert_eq!(std::fs::read(root.join("target"))?,b"owned body");Ok(())
 }
 #[test]fn real_restart_foreign_same_bytes_and_unknown_stage_not_hidden_or_deleted()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=j.reserve(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;let native=cloudsync_store::remote_store::direct_local_file_id(&f)?;record_created(&j,&op,&f)?;f.writer().write_all(b"same bytes")?;f.sync_all()?;let h=blake3::hash(b"same bytes").to_hex().to_string();j.seal(&op,&native,10,&h)?;drop(f);drop(j);
  std::fs::rename(root.join("stage"),root.join("original"))?;std::fs::write(root.join("stage"),b"same bytes")?;let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,SEALED);assert!(!j.owns_exact_pending("stage")?);assert_ne!(cloudsync_store::remote_store::direct_local_file_id(&File::open(root.join("stage"))?)?,native);assert_eq!(std::fs::read(root.join("stage"))?,b"same bytes");assert_eq!(std::fs::read(root.join("original"))?,b"same bytes");Ok(())
 }
 #[test]fn real_verified_member_final_receipt_no_replay_or_foreign_same_bytes()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;
  // Use the actual journal canonical root, not the pre-open TempDir locator.
  let root=j.root.clone();
  let bytes=b"authenticated bounded restored member";let len=bytes.len() as u64;let b3=blake3::hash(bytes).to_hex().to_string();
  assert!(j.inspect_single_publication(&root,"restore.bin",len,&b3)?.is_none());
  let stage=crate::local_ingress::LocalIngress::begin(&root,"restore.bin",j.clone())?;
  stage.publish_verified_member(&root,"restore.bin",bytes,&b3,||Ok(()))?;
  let receipt=j.inspect_single_publication(&root,"restore.bin",len,&b3)?.context("final receipt absent")?;
  let native=receipt.native().to_owned();receipt.verify()?;drop(receipt);drop(j);
  let j=RawJournal::open(&state,&root,"",&scope)?;
  let recovered=j.inspect_single_publication(&root,"restore.bin",len,&b3)?.context("recovery receipt absent")?;
  assert_eq!(recovered.native(),native);drop(recovered);
  assert_eq!(std::fs::read(root.join("restore.bin"))?,bytes);
  assert!(crate::local_ingress::LocalIngress::begin(&root,"restore.bin",j.clone()).is_err());
  std::fs::rename(root.join("restore.bin"),root.join("original-native.bin"))?;
  std::fs::write(root.join("restore.bin"),bytes)?;
  assert!(j.inspect_single_publication(&root,"restore.bin",len,&b3).is_err());
  assert_eq!(std::fs::read(root.join("restore.bin"))?,bytes);assert_eq!(std::fs::read(root.join("original-native.bin"))?,bytes);
  Ok(())
 }
 #[test]fn real_parallel_startup_does_not_cancel_uncreated_reserve()->Result<()>{
  let(_d,root,state,scope)=setup()?;let owner=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=owner.reserve(&root,"target","stage",&parent)?;let other=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&other,&op)?,RESERVED);assert!(!root.join("stage").exists());
  let f=security::open_move_io(&root.join("stage"),true)?;let id=cloudsync_store::remote_store::direct_local_file_id(&f)?;record_created(&owner,&op,&f)?;assert_eq!(phase(&other,&op)?,CREATED);assert!(other.owns_exact_pending("stage")?);drop(f);Ok(())
 }
 #[test]fn real_owned_ingress_recovery_retains_active_armed_and_legacy_stages()->Result<()>{
  for kind in ["active","armed","legacy","acl_changed","parent_changed"]{
   let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
   let op=j.reserve(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;let native=cloudsync_store::remote_store::direct_local_file_id(&f)?;record_created(&j,&op,&f)?;f.writer().write_all(b"owned body")?;f.sync_all()?;
   if kind=="active"{
    let other=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&other,&op)?,CREATED);assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&f)?,native);drop(other);drop(f);drop(j);
    let recovered=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&recovered,&op)?,ABANDONED);assert!(!root.join("stage").exists());continue
   }
   if kind=="armed"{let h=blake3::hash(b"owned body").to_hex().to_string();j.seal(&op,&native,10,&h)?;j.arm(&op,&native,10,&h)?;}
   // Synthetic persisted evidence mismatch, not a mutation of any actual user ACL.
   if kind=="legacy"{j.conn.lock().unwrap().execute("DELETE FROM local_ingress_owned_receipt WHERE op=?1",[&op])?;}
   if kind=="acl_changed"{j.conn.lock().unwrap().execute("UPDATE local_ingress_owned_receipt SET acl=?2 WHERE op=?1",params![op,blake3::hash(b"foreign acl").to_hex().to_string()])?;}
   if kind=="parent_changed"{j.conn.lock().unwrap().execute("UPDATE local_ingress_owned_receipt SET parent_full=?2 WHERE op=?1",params![op,"0000000000000001:00000000000000000000000000000001"])?;}
   drop(f);drop(j);let recovered=RawJournal::open(&state,&root,"",&scope)?;
   assert_eq!(phase(&recovered,&op)?,if kind=="armed"{ARMED}else{CREATED},"{kind}");
   assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&File::open(root.join("stage"))?)?,native);
   assert_eq!(std::fs::read(root.join("stage"))?,b"owned body");assert!(!root.join("target").exists());
  }Ok(())
 }

 #[test]fn retained_mount_recipe_selects_exact_durable_version_without_rewriting_v1()->Result<()>{
  for version in [MountedRecipeVersion::LegacyV1,MountedRecipeVersion::KeyedV2]{
   let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
   let op=j.reserve_retained_mount_source(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;
   let(path,parents)=cloudsync_store::remote_store::direct_local_path_lease(&j.root,"stage")?.context("fixture parent")?;
   let receipt=j.capture_created("stage",&path,&f,&parents)?;drop(parents);j.created(&op,&receipt)?;
   assert!(j.mounted_recipe_binding("target",&op,"logical").is_err());
   let recipe=blake3::hash(b"fixture exact recipe").to_hex().to_string();j.bind_mounted_recipe_versioned("target",&op,"logical",&recipe,version)?;
   if version==MountedRecipeVersion::LegacyV1{j.conn.lock().unwrap().execute("UPDATE local_ingress_intent SET mount_recipe_version=NULL WHERE op=?1",[&op])?;}
   f.writer().write_all(b"acknowledged body")?;f.sync_all()?;drop(f);drop(j);
   let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(j.mounted_recipe_binding("target",&op,"logical")?,(version,recipe.clone()));
   assert!(j.require_mounted_recipe_versioned("target",&op,"logical",&recipe,if version==MountedRecipeVersion::LegacyV1{MountedRecipeVersion::KeyedV2}else{MountedRecipeVersion::LegacyV1}).is_err());
   assert!(j.mounted_recipe_binding("foreign",&op,"logical").is_err());
   assert!(j.mounted_recipe_binding("target",&op,"other").is_err());
   let persisted:Option<i64>=j.conn.lock().unwrap().query_row("SELECT mount_recipe_version FROM local_ingress_intent WHERE op=?1",[&op],|r|r.get(0))?;
   assert_eq!(persisted,if version==MountedRecipeVersion::LegacyV1{None}else{Some(2)});
   j.conn.lock().unwrap().execute("DELETE FROM local_ingress_owned_receipt WHERE op=?1",[&op])?;
   assert!(j.mounted_recipe_binding("target",&op,"logical").is_err());
   assert_eq!(std::fs::read(root.join("stage"))?,b"acknowledged body");assert!(!root.join("target").exists());
  }Ok(())
 }
 #[test]fn retained_mounted_source_survives_restart_and_abandoned_successor()->Result<()>{
  let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
  let op=j.reserve_retained_mount_source(&root,"target","mounted-stage",&parent)?;
  let f=security::open_move_io(&root.join("mounted-stage"),true)?;
  let native=cloudsync_store::remote_store::direct_local_file_id(&f)?;
  let(path,parents)=cloudsync_store::remote_store::direct_local_path_lease(&j.root,"mounted-stage")?.context("fixture parent")?;
  let receipt=j.capture_created("mounted-stage",&path,&f,&parents)?;drop(parents);j.created(&op,&receipt)?;
  f.writer_at(4).write_all(b"tail")?;f.writer_at(0).write_all(b"head")?;f.sync_all()?;
  assert!(j.arm_cleanup_known_unpublished(&op,&native,false).is_err());drop(f);drop(j);
  let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,CREATED);assert_eq!(std::fs::read(root.join("mounted-stage"))?,b"headtail");
  assert_eq!(j.pending_mounted_op("target")?,Some(op.clone()));assert_eq!(j.mounted_source_status("target",&op)?,MountedSourceStatus::Writable);
  let recipe=blake3::hash(b"fixture actual path codec").to_hex().to_string();
  assert!(j.require_mounted_recipe("target",&op,"logical",&recipe).is_err());
  j.bind_mounted_recipe("target",&op,"logical",&recipe)?;
  assert!(j.bind_mounted_recipe("target",&op,"logical",&recipe).is_err());
  j.require_mounted_recipe("target",&op,"logical",&recipe)?;
  assert!(j.require_mounted_recipe("target",&op,"other",&recipe).is_err());
  assert!(j.require_mounted_recipe("target",&op,"logical",&blake3::hash(b"different").to_hex().to_string()).is_err());
  assert_eq!(j.mounted_pending_names(10)?,vec![(op.clone(),"target".into(),Some("logical".into()))]);
  assert!(j.pending_mounted_op("TARGET").is_err());assert!(j.mounted_source_status("foreign",&op).is_err());
  assert!(j.reserve(&root,"target","foreign",&parent).is_err());
  let h=blake3::hash(b"headtail").to_hex().to_string();j.seal(&op,&native,8,&h)?;
  let successor=j.reserve_transform_successor(&root,&op,&native,8,&h,"target","wire-stage",&parent)?;
  j.cancel_uncreated(&successor,"wire-stage")?;
  assert!(j.arm_cleanup_known_unpublished(&op,&native,false).is_err());
  assert!(j.reserve(&root,"target","foreign",&parent).is_err());drop(j);
  let j=RawJournal::open(&state,&root,"",&scope)?;assert_eq!(phase(&j,&op)?,SEALED);assert_eq!(phase(&j,&successor)?,ABANDONED);
  assert_eq!(j.mounted_source_status("target",&op)?,MountedSourceStatus::SealedRetry{logical_len:8});
  assert_eq!(std::fs::read(root.join("mounted-stage"))?,b"headtail");assert!(!root.join("target").exists());Ok(())
 }

 #[test]fn actual_linked_transform_source_retained_until_exact_successor_terminal()->Result<()>{
  for committed in [false,true]{
   let(_d,root,state,scope)=setup()?;let j=RawJournal::open(&state,&root,"",&scope)?;let parent=security::identity(&root,true)?;
   let source=j.reserve(&root,"target","stage",&parent)?;let f=security::open_move_io(&root.join("stage"),true)?;
   let raw_id=cloudsync_store::remote_store::direct_local_file_id(&f)?;record_created(&j,&source,&f)?;
   f.writer().write_all(b"logical ingress")?;f.sync_all()?;let lh=blake3::hash(b"logical ingress").to_hex().to_string();
   j.seal(&source,&raw_id,15,&lh)?;
   let wire=j.reserve_transform_successor(&root,&source,&raw_id,15,&lh,"target","wire",&parent)?;
   assert!(j.arm(&source,&raw_id,15,&lh).is_err());assert!(j.arm_cleanup_known_unpublished(&source,&raw_id,false).is_err());
   assert!(j.reserve(&root,"target","foreign",&parent).is_err());
   let w=security::open_move_io(&root.join("wire"),true)?;let wire_id=cloudsync_store::remote_store::direct_local_file_id(&w)?;
   let(path,parents)=cloudsync_store::remote_store::direct_local_path_lease(&j.root,"wire")?.context("fixture held final parent")?;
   let receipt=j.capture_created("wire",&path,&w,&parents)?;drop(parents);j.created(&wire,&receipt)?;
   w.writer().write_all(b"actual stored wire")?;w.sync_all()?;let wh=blake3::hash(b"actual stored wire").to_hex().to_string();
   j.seal(&wire,&wire_id,18,&wh)?;j.arm(&wire,&wire_id,18,&wh)?;
   if committed{security::rename_locked(&w,&root.join("target"))?;}
   drop(w);drop(f);drop(j);
   let recovered=RawJournal::open(&state,&root,"",&scope)?;
   if committed{
    assert_eq!(phase(&recovered,&wire)?,COMMITTED);assert_eq!(phase(&recovered,&source)?,ABANDONED);
    assert!(!root.join("stage").exists()&&!root.join("wire").exists());
    assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&File::open(root.join("target"))?)?,wire_id);
    assert_eq!(std::fs::read(root.join("target"))?,b"actual stored wire");
   }else{
    assert_eq!(phase(&recovered,&wire)?,ARMED);assert_eq!(phase(&recovered,&source)?,SEALED);
    assert_eq!(cloudsync_store::remote_store::direct_local_file_id(&File::open(root.join("stage"))?)?,raw_id);
    assert_eq!(std::fs::read(root.join("stage"))?,b"logical ingress");
    assert_eq!(std::fs::read(root.join("wire"))?,b"actual stored wire");assert!(!root.join("target").exists());
   }
  }
  Ok(())
 }

}
