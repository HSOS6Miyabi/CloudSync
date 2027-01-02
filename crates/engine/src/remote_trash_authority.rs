//! Exact CS-owned trash namespace authority. Same state.db and owner as
//! history/group journal; no provider activity, no directory adoption.
use super::*;
use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleStatus,RecycleStrategy,RecentReactivationStatus,recent_reactivation_status};
use cloudsync_base::remote_history::{HistoryStatus,QualifiedHistoryReactivation};
pub(super) fn ensure_trash_schema(conn:&mut Connection)->Result<()>{
 cloudsync_workspace_state::ensure_schema(conn,"remote_recycle_root",1,|tx|{
  tx.execute_batch("CREATE TABLE remote_recycle_root(scope TEXT PRIMARY KEY,owner TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2),reserve BLOB NOT NULL,reserve_b3 TEXT NOT NULL,proof BLOB,proof_b3 TEXT,creation_readback TEXT,CHECK((proof IS NULL)=(proof_b3 IS NULL)),CHECK((proof IS NULL)=(creation_readback IS NULL)),CHECK((phase=2)=(proof IS NOT NULL))) WITHOUT ROWID;
  CREATE TABLE remote_recycle_directory(scope TEXT NOT NULL,owner TEXT NOT NULL,path_guard TEXT NOT NULL,relative TEXT NOT NULL,parent_id TEXT NOT NULL,absence_proof TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2),directory_id TEXT,proof TEXT,PRIMARY KEY(scope,path_guard),CHECK((phase=2)=(directory_id IS NOT NULL)),CHECK((directory_id IS NULL)=(proof IS NULL))) WITHOUT ROWID;
  CREATE UNIQUE INDEX remote_recycle_directory_id ON remote_recycle_directory(scope,directory_id) WHERE phase=2;")?;Ok(())
 })
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrashRootProof{pub root_id:String,pub trash_folder_id:String,pub marker_id:String,pub marker_version:String,pub marker_b3:[u8;32]}
impl TrashRootProof{
 fn validate(&self)->Result<()>{
  ensure!([&self.root_id,&self.trash_folder_id,&self.marker_id,&self.marker_version].into_iter().all(|s|identity(s))&&self.marker_b3!=[0;32]&&self.root_id!=self.trash_folder_id&&self.marker_id!=self.trash_folder_id&&self.root_id!=self.marker_id,"trash root/marker identity invalid");Ok(())
 }
}
#[doc(hidden)] pub struct FreshTrashRootReservation{scope:[u8;32],owner:[u8;32],root_id:String,marker_nonce:String}
impl FreshTrashRootReservation{
 #[doc(hidden)] pub fn scope(&self)->[u8;32]{self.scope}
 #[doc(hidden)] pub fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn root_id(&self)->&str{&self.root_id}
 pub(crate) fn marker_nonce(&self)->&str{&self.marker_nonce}
}
#[doc(hidden)] pub struct TrashDirectoryReservation{scope:[u8;32],owner:[u8;32],relative:String,parent_id:String}
impl TrashDirectoryReservation{
 #[doc(hidden)] pub fn scope(&self)->[u8;32]{self.scope}
 #[doc(hidden)] pub fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn relative(&self)->&str{&self.relative}
 pub(crate) fn parent_id(&self)->&str{&self.parent_id}
}
/// Constructed only after actual owned marker/root re-observation and
/// durable prior receipt. This identifies own trash, NOT a native provider bin.
#[doc(hidden)] pub struct OwnedTrashAuthority{scope:[u8;32],owner:[u8;32],proof:TrashRootProof}
impl OwnedTrashAuthority{
 #[doc(hidden)] pub fn scope(&self)->[u8;32]{self.scope}
 #[doc(hidden)] pub fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn proof(&self)->&TrashRootProof{&self.proof}
}
/// Same actual root, both processors really enabled, explicit CS-owned route selected
/// even on native-capable backend, fresh owned trash and history receipt, actual migration capability.
pub struct OwnedTrashRoute{scope:[u8;32],owner:[u8;32],proof:TrashRootProof}
impl OwnedTrashRoute{pub(crate) fn proof(&self)->&TrashRootProof{&self.proof}}
pub struct RecentHistoryAuthority{scope:[u8;32],owner:[u8;32],trash:TrashRootProof,history:ScopeProof}
impl RecentHistoryAuthority{
 #[doc(hidden)] pub fn scope(&self)->[u8;32]{self.scope}
 #[doc(hidden)] pub fn owner(&self)->[u8;32]{self.owner}
 #[doc(hidden)] pub fn trash(&self)->&TrashRootProof{&self.trash}
 #[doc(hidden)] pub fn history(&self)->&ScopeProof{&self.history}
}
impl HistoryJournal{
 pub(crate) fn reserve_trash_root(&mut self,root_id:&str,marker_nonce:&str,actual_absence:[u8;32],cap:&ScopedOwnedRecycleCapabilities)->Result<()>{
  ensure!(identity(root_id)&&op_id(marker_nonce)&&actual_absence!=[0;32]&&cap.fully_qualified(self.scope),"trash fresh root unqualified");
  let(raw,b3)=canonical(&(root_id,marker_nonce,actual_absence))?;
  self.conn.execute("INSERT INTO remote_recycle_root(scope,owner,phase,reserve,reserve_b3) VALUES(?1,?2,0,?3,?4)",params![hex(self.scope),hex(self.owner),raw,b3])?;Ok(())
 }
 pub(crate) fn arm_trash_root_create(&mut self,root_id:&str,marker_nonce:&str,actual_absence:[u8;32])->Result<FreshTrashRootReservation>{
  let(raw,b3)=canonical(&(root_id,marker_nonce,actual_absence))?;
  ensure!(self.conn.execute("UPDATE remote_recycle_root SET phase=1 WHERE scope=?1 AND owner=?2 AND phase=0 AND reserve=?3 AND reserve_b3=?4",params![hex(self.scope),hex(self.owner),raw,b3])?==1,"trash root arm refused");
  Ok(FreshTrashRootReservation{scope:self.scope,owner:self.owner,root_id:root_id.into(),marker_nonce:marker_nonce.into()})
 }
 pub(crate) fn verify_created_trash_root(&mut self,ticket:FreshTrashRootReservation,proof:&TrashRootProof,actual_absence:[u8;32],exact_creation_readback:[u8;32])->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner,"trash root ticket differs");
  self.reconcile_created_trash_root(&ticket.root_id,&ticket.marker_nonce,actual_absence,proof,exact_creation_readback)
 }
 pub(crate) fn reconcile_created_trash_root(&mut self,root_id:&str,marker_nonce:&str,actual_absence:[u8;32],proof:&TrashRootProof,exact_creation_readback:[u8;32])->Result<()>{
  proof.validate()?;ensure!(proof.root_id==root_id&&exact_creation_readback!=[0;32],"trash root actual creation proof absent");
  let(raw,b3)=canonical(&(root_id,marker_nonce,actual_absence))?;let(pr,pb)=canonical(proof)?;
  ensure!(self.conn.execute("UPDATE remote_recycle_root SET phase=2,proof=?5,proof_b3=?6,creation_readback=?7 WHERE scope=?1 AND owner=?2 AND phase=1 AND reserve=?3 AND reserve_b3=?4",params![hex(self.scope),hex(self.owner),raw,b3,pr,pb,hex(exact_creation_readback)])?==1,"trash root verify refused");Ok(())
 }
 #[doc(hidden)] pub fn require_owned_trash_root(&self,proof:&TrashRootProof)->Result<OwnedTrashAuthority>{
  self.read_view().require_owned_trash_root(proof)
 }
 fn trash_directory_parent(&self,proof:&TrashRootProof,relative:&str,parent_id:&str)->Result<()>{
  self.read_view().trash_directory_parent(proof,relative,parent_id)
 }
 pub(crate) fn reserve_trash_directory(&mut self,proof:&TrashRootProof,relative:&str,parent_id:&str,actual_absence:[u8;32])->Result<()>{
  self.trash_directory_parent(proof,relative,parent_id)?;ensure!(actual_absence!=[0;32],"trash directory absence unproved");
  self.conn.execute("INSERT INTO remote_recycle_directory(scope,owner,path_guard,relative,parent_id,absence_proof,phase) VALUES(?1,?2,?3,?4,?5,?6,0)",params![hex(self.scope),hex(self.owner),relative.to_lowercase(),relative,parent_id,hex(actual_absence)])?;Ok(())
 }
 pub(crate) fn arm_trash_directory_create(&mut self,proof:&TrashRootProof,relative:&str,parent_id:&str)->Result<TrashDirectoryReservation>{
  self.trash_directory_parent(proof,relative,parent_id)?;
  ensure!(self.conn.execute("UPDATE remote_recycle_directory SET phase=1 WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND relative=?4 AND parent_id=?5 AND phase=0",params![hex(self.scope),hex(self.owner),relative.to_lowercase(),relative,parent_id])?==1,"trash directory arm refused");
  Ok(TrashDirectoryReservation{scope:self.scope,owner:self.owner,relative:relative.into(),parent_id:parent_id.into()})
 }
 pub(crate) fn verify_created_trash_directory(&mut self,proof:&TrashRootProof,ticket:TrashDirectoryReservation,directory_id:&str,exact_creation_readback:[u8;32])->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner,"trash directory ticket differs");
  self.reconcile_created_trash_directory(proof,&ticket.relative,&ticket.parent_id,directory_id,exact_creation_readback)
 }
 pub(crate) fn reconcile_created_trash_directory(&mut self,proof:&TrashRootProof,relative:&str,parent_id:&str,directory_id:&str,exact_creation_readback:[u8;32])->Result<()>{
  self.trash_directory_parent(proof,relative,parent_id)?;
  ensure!(identity(directory_id)&&![parent_id,&proof.root_id,&proof.trash_folder_id,&proof.marker_id].contains(&directory_id)&&exact_creation_readback!=[0;32],"trash directory actual identity absent");
  ensure!(self.conn.execute("UPDATE remote_recycle_directory SET phase=2,directory_id=?6,proof=?7 WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND relative=?4 AND parent_id=?5 AND phase=1",params![hex(self.scope),hex(self.owner),relative.to_lowercase(),relative,parent_id,directory_id,hex(exact_creation_readback)])?==1,"trash directory verify refused");Ok(())
 }
 pub(crate) fn require_trash_directory(&self,proof:&TrashRootProof,relative:&str,directory_id:&str,parent_id:&str)->Result<()>{
  self.read_view().require_trash_directory(proof,relative,directory_id,parent_id)
 }
 #[doc(hidden)] pub fn bind_owned_trash_route(&self,proof:&TrashRootProof,actual:&ScopedOwnedRecycleCapabilities,status:&RecycleStatus)->Result<OwnedTrashRoute>{
  self.require_owned_trash_root(proof)?;
  ensure!(actual.fully_qualified(self.scope)&&status.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)&&status.route==cloudsync_base::remote_recycle::RecycleRoute::ManagedEnabled&&status.effective_enabled==Some(true),"actual CS-owned trash route not enabled");
  Ok(OwnedTrashRoute{scope:self.scope,owner:self.owner,proof:proof.clone()})
 }
 pub(crate) fn require_owned_trash_route(&self,a:&OwnedTrashRoute)->Result<()>{ensure!(a.scope==self.scope&&a.owner==self.owner,"CS-owned recycle route binding differs");self.require_owned_trash_root(a.proof())?;Ok(())}
 #[doc(hidden)] pub fn bind_recent_history_authority(&self,history_proof:&ScopeProof,trash_proof:&TrashRootProof,history:&HistoryStatus,recycle:&RecycleStatus,actual:&ScopedOwnedRecycleCapabilities,cap:&QualifiedHistoryReactivation)->Result<RecentHistoryAuthority>{
  cap.require_scope(self.scope)?;self.require_owned_root(history_proof)?;self.require_owned_trash_root(trash_proof)?;
  ensure!(history_proof.root_id==trash_proof.root_id&&history_proof.history_folder_id!=trash_proof.trash_folder_id&&actual.fully_qualified(self.scope)&&recycle.selected_strategy==Some(RecycleStrategy::MoveToOwnedTrash)&&recent_reactivation_status(history,recycle)==RecentReactivationStatus::Active,"only actual owned trash + effective history may reactivate");
  Ok(RecentHistoryAuthority{scope:self.scope,owner:self.owner,trash:trash_proof.clone(),history:history_proof.clone()})
 }
 pub(crate) fn require_recent_history_authority(&self,a:&RecentHistoryAuthority)->Result<()>{
  ensure!(a.scope==self.scope&&a.owner==self.owner&&a.history.root_id==a.trash.root_id,"recent history authority differs");
  self.require_owned_root(&a.history)?;self.require_owned_trash_root(&a.trash)?;Ok(())
 }
}

impl HistoryReadView<'_>{
 #[doc(hidden)] pub fn require_owned_trash_root(&self,proof:&TrashRootProof)->Result<OwnedTrashAuthority>{
  proof.validate()?;let(raw,b3):(Vec<u8>,String)=self.conn.query_row("SELECT proof,proof_b3 FROM remote_recycle_root WHERE scope=?1 AND owner=?2 AND phase=2",params![hex(self.scope),hex(self.owner)],|r|Ok((r.get(0)?,r.get(1)?)))?;
  ensure!(&decode::<TrashRootProof>(&raw,&b3)?==proof,"owned trash root changed");
  Ok(OwnedTrashAuthority{scope:self.scope,owner:self.owner,proof:proof.clone()})
 }
 fn trash_directory_parent(&self,proof:&TrashRootProof,relative:&str,parent_id:&str)->Result<()>{
  self.require_owned_trash_root(proof)?;
  let mut parts=relative.split('/');let group=parts.next().context("trash group absent")?;
  ensure!(op_id(group)&&parts.next().is_none_or(|p|matches!(p,"current"|"history"))&&wps365_sdk::model::valid_path(relative)&&!wps365_sdk::model::has_reserved_dot_segment(relative)&&relative.split('/').all(|s|s.encode_utf16().count()<=255)&&identity(parent_id),"trash directory identity invalid");
  if let Some((parent,_))=relative.rsplit_once('/'){
   let(saved,id):(String,String)=self.conn.query_row("SELECT relative,directory_id FROM remote_recycle_directory WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND phase=2",params![hex(self.scope),hex(self.owner),parent.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?)))?;
   ensure!(saved==parent&&id==parent_id,"trash parent identity drift");
  }else{ensure!(parent_id==proof.trash_folder_id,"trash root parent differs");}
  Ok(())
 }
 pub(crate) fn require_trash_directory(&self,proof:&TrashRootProof,relative:&str,directory_id:&str,parent_id:&str)->Result<()>{
  self.trash_directory_parent(proof,relative,parent_id)?;
  let id:Option<String>=self.conn.query_row("SELECT directory_id FROM remote_recycle_directory WHERE scope=?1 AND owner=?2 AND path_guard=?3 AND relative=?4 AND parent_id=?5 AND phase=2",params![hex(self.scope),hex(self.owner),relative.to_lowercase(),relative,parent_id],|r|r.get(0)).optional()?;
  ensure!(id.as_deref()==Some(directory_id),"trash directory not owned");Ok(())
 }
}
