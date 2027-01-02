//! Metadata-only remote history state.db protocol. No body or remote write.
//! Actual worker passes its verified registered owner and exact provider
//! scope. Transport must prove every native operation before the corresponding
//! CAS. An armed unknown is retained indefinitely until exact reconciliation.
use anyhow::{ensure,Context,Result};
use cloudsync_base::remote_history::{archive_path,ArchivedVersion,QualifiedHistoryMove,QualifiedPermanentDelete};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Serialize,Deserialize,de::DeserializeOwned};
const MODULE:&str="remote_history";
#[path="remote_history_group_journal.rs"] mod group;
pub(crate) use group::{ArmedHistoryGroupMember,ArmedHistoryReactivationMember,ArmedHistoryReactivationPublish,GroupHistoryAuthority};
#[path="remote_trash_authority.rs"] mod trash;
#[path="remote_history_flow.rs"] pub(crate) mod flow;
#[cfg(windows)]
#[path="remote_history_detached_read.rs"] pub(crate) mod detached_read;
#[path="remote_history_new_publication.rs"] pub(crate) mod new_publication;
#[path="remote_history_restore_projection.rs"] pub(crate) mod restore_projection;
#[path="remote_history_local_native.rs"] pub(crate) mod local_native;
#[path="remote_recycle_flow.rs"] pub(crate) mod recycle_flow;
#[path="remote_recycle_route_transition_journal.rs"] pub(crate) mod recycle_switch;
#[path="remote_management_namespace.rs"] pub(crate) mod namespace;
pub(crate) use trash::{TrashRootProof,FreshTrashRootReservation,TrashDirectoryReservation,OwnedTrashAuthority,OwnedTrashRoute,RecentHistoryAuthority};
const MAX_META:usize=128*1024;
fn canonical<T:Serialize>(v:&T)->Result<(Vec<u8>,String)>{
 let raw=serde_json::to_vec(v)?;ensure!(raw.len()<=MAX_META,"history metadata limit");let b3=blake3::hash(&raw).to_hex().to_string();Ok((raw,b3))
}
fn decode<T:DeserializeOwned+Serialize>(raw:&[u8],b3:&str)->Result<T>{
 ensure!(raw.len()<=MAX_META&&blake3::hash(raw).to_hex().as_str()==b3,"history journal metadata integrity");
 let v:T=serde_json::from_slice(raw)?;ensure!(canonical(&v)?.0==raw,"history metadata not canonical");Ok(v)
}
fn identity(v:&str)->bool{!v.is_empty()&&v.len()<=2048&&!v.chars().any(char::is_control)}
fn hex(b:[u8;32])->String{blake3::Hash::from_bytes(b).to_hex().to_string()}
fn op_id(op:&str)->bool{op.len()==32&&op.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScopeProof{
 pub root_id:String,pub history_folder_id:String,pub marker_id:String,pub marker_version:String,pub marker_b3:[u8;32],
}
impl ScopeProof{
 fn validate(&self)->Result<()>{ensure!([&self.root_id,&self.history_folder_id,&self.marker_id,&self.marker_version].into_iter().all(|s|identity(s))&&self.marker_b3!=[0;32]&&self.root_id!=self.history_folder_id&&self.marker_id!=self.history_folder_id,"history owned root/marker identity");Ok(())}
}
/// Only the successful durable 0→1 dispatch-arm CAS produces this token.
/// The transport may consume it to issue one new-root native create. It may
/// not derive it from an existing folder or from a later read-only census.
pub(crate) struct FreshHistoryRootReservation{scope:[u8;32],owner:[u8;32],root_id:String,marker_nonce:String}
impl FreshHistoryRootReservation{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn root_id(&self)->&str{&self.root_id}
 pub(crate) fn marker_nonce(&self)->&str{&self.marker_nonce}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum AfterArchive {Replace}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ArchiveIntent{
 pub logical_id:[u8;32],pub original_relative:String,pub archive_relative:String,pub unix_ms:u64,
 pub old_id:String,pub old_version:String,pub stored_bytes:Option<u64>,pub after:AfterArchive,
}
impl ArchiveIntent{
 fn validate(&self)->Result<()>{
  ensure!(self.logical_id!=[0;32]&&identity(&self.old_id)&&identity(&self.old_version)
   &&self.archive_relative==archive_path(&self.original_relative,self.unix_ms)?,"history archive intent identity");Ok(())
 }
 fn matches(&self,v:&ArchivedVersion)->bool{
  self.logical_id==v.logical_id&&self.original_relative==v.original_relative&&self.archive_relative==v.archive_relative&&self.unix_ms==v.unix_ms
   &&self.stored_bytes.is_none_or(|n|v.stored_bytes==Some(n))&&identity(&v.object_id)&&identity(&v.object_version)
 }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i64)]
pub(crate) enum ArchivePhase{Prepared=0,MoveArmed=1,ArchivedVerified=2,MutationArmed=3,Settled=4,DefiniteNoMove=5}
impl ArchivePhase{fn decode(v:i64)->Result<Self>{Ok(match v{0=>Self::Prepared,1=>Self::MoveArmed,2=>Self::ArchivedVerified,3=>Self::MutationArmed,4=>Self::Settled,5=>Self::DefiniteNoMove,_=>anyhow::bail!("history phase invalid")})}}
/// One-use execution tickets issued only by a committed phase CAS. After
/// crash the armed row can be inspected/reconciled, but never re-issued.
/// Exact relative directory create authorization, produced once by the
/// durable arm CAS only. Parent must already be the verified owned history
/// folder or a verified child; no existing unknown directory is adopted.
pub(crate) struct HistoryDirectoryReservation{scope:[u8;32],owner:[u8;32],relative:String,parent_id:String}
impl HistoryDirectoryReservation{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn relative(&self)->&str{&self.relative}
 pub(crate) fn parent_id(&self)->&str{&self.parent_id}
}
pub(crate) struct ArmedHistoryMove{scope:[u8;32],owner:[u8;32],op:String,intent:ArchiveIntent}
impl ArmedHistoryMove{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn op(&self)->&str{&self.op}
 pub(crate) fn intent(&self)->&ArchiveIntent{&self.intent}
}
pub(crate) struct ArmedPermanentPurge{scope:[u8;32],owner:[u8;32],op:String,record:ArchivedVersion}
impl ArmedPermanentPurge{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn op(&self)->&str{&self.op}
 pub(crate) fn record(&self)->&ArchivedVersion{&self.record}
}
pub(crate) struct HistoryJournal{conn:Connection,scope:[u8;32],owner:[u8;32]}
/// Borrowed read-side view. Actual UI observation constructs this only
/// inside the existing SDK's authenticated READ_ONLY state snapshot.
/// No schema bootstrap, nested txn, writer connection, or dispatch API.
/// Existing active journal users share the same exact query proof helpers.
pub(crate) struct HistoryReadView<'a>{conn:&'a Connection,scope:[u8;32],owner:[u8;32]}
impl<'a> HistoryReadView<'a>{
 pub(crate) fn from_settled_snapshot(tx:&'a rusqlite::Transaction<'_>,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32],"history readonly owner scope absent");
  let query_only:bool=tx.pragma_query_value(None,"query_only",|r|r.get(0))?;
  ensure!(query_only&&tx.is_readonly(rusqlite::DatabaseName::Main)?,"history readonly snapshot must be actual READ_ONLY and query_only");
  require_history_policy_transition_settled(tx,scope,owner)?;
  let present:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module=?1 AND version=1)",[MODULE],|r|r.get(0))?;
  ensure!(present,"active history readonly schema absent");
  Ok(Self{conn:tx,scope,owner})
 }
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn require_owned_root(&self,proof:&ScopeProof)->Result<()>{
  proof.validate()?;
  let(pr,pb): (Vec<u8>,String)=self.conn.query_row("SELECT proof,proof_b3 FROM remote_history_root WHERE scope=?1 AND owner=?2 AND phase=2",params![hex(self.scope),hex(self.owner)],|r|Ok((r.get(0)?,r.get(1)?)))?;
  ensure!(&decode::<ScopeProof>(&pr,&pb)?==proof,"history owned root proof changed");Ok(())
 }
 fn directory_parent(&self,proof:&ScopeProof,relative:&str,parent_id:&str)->Result<()>{
  self.require_owned_root(proof)?;
  ensure!(wps365_sdk::model::valid_path(relative)&&!wps365_sdk::model::has_reserved_dot_segment(relative)
   &&relative.split('/').all(|s|s.encode_utf16().count()<=255)&&identity(parent_id),"invalid history directory identity");
  if let Some((parent,_))=relative.rsplit_once('/'){
   let (saved,actual):(String,String)=self.conn.query_row("SELECT relative,directory_id FROM remote_history_directory WHERE scope=?1 AND path_guard=?2 AND phase=2",params![hex(self.scope),parent.to_lowercase()],|r|Ok((r.get(0)?,r.get(1)?)))?;
   ensure!(saved==parent&&actual==parent_id,"history directory parent proof changed");
  }else{ensure!(parent_id==proof.history_folder_id,"history root parent differs");}
  Ok(())
 }
 pub(crate) fn require_directory(&self,proof:&ScopeProof,relative:&str,directory_id:&str,parent_id:&str)->Result<()>{
  self.directory_parent(proof,relative,parent_id)?;
  let saved:Option<String>=self.conn.query_row("SELECT directory_id FROM remote_history_directory WHERE scope=?1 AND path_guard=?2 AND relative=?3 AND parent_id=?4 AND phase=2",params![hex(self.scope),relative.to_lowercase(),relative,parent_id],|r|r.get(0)).optional()?;
  ensure!(saved.as_deref()==Some(directory_id),"history directory not owned or identity changed");Ok(())
 }
 pub(crate) fn archive_metadata_census(&self,proof:&ScopeProof)->Result<(u64,Vec<ArchivedVersion>)>{
  let mut versions=Vec::new();
  let sequence=self.archive_metadata_visit(proof,||false,|version|{versions.push(version);Ok(())})?;
  Ok((sequence,versions))
 }
 /// Shared exact metadata cursor. The detached read consumer can compare
 /// the second qualified snapshot one row at a time, rather than retaining
 /// a second entire inventory. Existing synchronous callers keep one Vec.
 fn archive_metadata_visit(&self,proof:&ScopeProof,cancelled:impl Fn()->bool,
  mut visit:impl FnMut(ArchivedVersion)->Result<()>)->Result<u64>{
  ensure!(!cancelled(),"history metadata observation cancelled");
  self.require_owned_root(proof)?;
  let scope=hex(self.scope);
  let tx=self.conn;
  let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND phase<4)
    OR EXISTS(SELECT 1 FROM remote_history_purge WHERE scope=?1 AND phase<2)
    OR EXISTS(SELECT 1 FROM remote_history_directory WHERE scope=?1 AND phase<2)
    OR EXISTS(SELECT 1 FROM remote_history_recycle_group WHERE scope=?1 AND phase IN(0,3,5))
    OR EXISTS(SELECT 1 FROM remote_history_reactivation WHERE scope=?1 AND phase<2)",params![scope],|r|r.get(0))?;
  ensure!(!pending,"history unresolved mutation; complete inventory unavailable");
  // Rows are never physically removed from these metadata tables, so the
  // selected count of settled transitions cannot regress within this owner.
  let sequence:u64=tx.query_row("SELECT 1+(SELECT count(*) FROM remote_history_archive WHERE scope=?1)
    +(SELECT count(*) FROM remote_history_purge WHERE scope=?1 AND phase=2)
    +(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND delete_state=2)
    +(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND restore_state=2)
    +(SELECT count(*) FROM remote_history_group_member WHERE scope=?1 AND purge_state=2)
    +(SELECT count(*) FROM remote_history_reactivation_member WHERE scope=?1 AND state=2)",params![scope],|r|r.get(0))?;
  let mut stmt=tx.prepare("SELECT a.raw,a.b3 FROM remote_history_archive a WHERE a.scope=?1 AND a.purged=0 AND NOT EXISTS(SELECT 1 FROM remote_history_group_member m JOIN remote_history_recycle_group g ON m.scope=g.scope AND m.op=g.op WHERE m.scope=a.scope AND m.archive_guard=a.archive_guard AND g.phase=1) ORDER BY a.logical_guard,a.unix_ms")?;
  let rows=stmt.query_map(params![scope],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,String>(1)?)))?;
  for row in rows{
   ensure!(!cancelled(),"history metadata observation cancelled");
   let(raw,b3)=row?;visit(decode::<ArchivedVersion>(&raw,&b3)?)?;
  }
  ensure!(!cancelled(),"history metadata observation cancelled");
  Ok(sequence)
 }
}
impl HistoryJournal{
 pub(crate) fn read_view(&self)->HistoryReadView<'_>{HistoryReadView{conn:&self.conn,scope:self.scope,owner:self.owner}}
}

/// Noncreating admission for a policy on/off/retention edit. Missing
/// qualified schema with no corresponding tables means there is no journal
/// for this state, NOT an empty actual remote inventory. Existing pending
/// evidence may not be erased by switching off history capture.
pub(crate) fn require_history_policy_transition_settled(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<()>{
 ensure!(scope!=[0;32]&&owner!=[0;32],"history transition scope missing");
 require_probe_ledger_settled(conn,scope,owner)?;
 new_publication::require_new_publication_settled(conn,scope,owner)?;
 restore_projection::require_settled(conn,scope,owner)?;
 let scope=hex(scope);let owner=hex(owner);
 let module=|name:&str|->Result<Option<i64>>{Ok(conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[name],|r|r.get(0)).optional()?)};
 let table=|name:&str|->Result<bool>{Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",[name],|r|r.get(0))?)};
 match module(MODULE)?{
  None=>{for name in ["remote_history_root","remote_history_intent","remote_history_archive","remote_history_purge"]{ensure!(!table(name)?,"history journal schema unknown");}}
  Some(1)=>{
   let mismatch:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_root WHERE scope=?1 AND (owner<>?2 OR phase<2))",params![scope,owner],|r|r.get(0))?;
   ensure!(!mismatch,"history owned root enrollment or owner binding unresolved");
   let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND phase<4) OR EXISTS(SELECT 1 FROM remote_history_purge WHERE scope=?1 AND phase<2)",params![scope],|r|r.get(0))?;
   ensure!(!pending,"history operation unresolved; policy transition held");
   let orphan:bool=conn.query_row("SELECT (EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1) OR EXISTS(SELECT 1 FROM remote_history_archive WHERE scope=?1) OR EXISTS(SELECT 1 FROM remote_history_purge WHERE scope=?1))
     AND NOT EXISTS(SELECT 1 FROM remote_history_root WHERE scope=?1 AND owner=?2 AND phase=2)",params![scope,owner],|r|r.get(0))?;
   ensure!(!orphan,"history journal owner root absent");
  }
  Some(_)=>anyhow::bail!("history journal schema unknown"),
 }
 // Noncreating policy fence for confirmed publication awaiting index
 // projection. Old phase4 without the new exact link remains HOLD.
 match module("remote_history_replace_projection")?{
  None=>{
   ensure!(!table("remote_history_replace_projection")?,"history projection schema orphan");
   if module(MODULE)?==Some(1){let old:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND phase=4)",[&scope],|r|r.get(0))?;ensure!(!old,"old history projection lacks exact receipt");}
  },
  Some(1)=>{
   let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_replace_projection WHERE scope=?1 AND (owner<>?2 OR projected IS NULL)) OR EXISTS(SELECT 1 FROM remote_history_intent i LEFT JOIN remote_history_replace_projection p ON p.scope=i.scope AND p.op=i.op WHERE i.scope=?1 AND i.phase=4 AND p.op IS NULL)",params![scope,owner],|r|r.get(0))?;
   ensure!(!pending,"history replacement index projection unresolved");
  },
  Some(_)=>anyhow::bail!("history projection schema unknown"),
 }
 match module("remote_history_directory")?{
  None=>ensure!(!table("remote_history_directory")?,"history directory schema unknown"),
  Some(1)=>{
   let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_directory WHERE scope=?1 AND phase<2)",params![scope],|r|r.get(0))?;
   ensure!(!pending,"history directory create unresolved");
  }
  Some(_)=>anyhow::bail!("history directory schema unknown"),
 }
 // A new recycle-group module must add its own pending check before any
 // group runtime can activate. Until then even its unexpected presence holds.
 match module("remote_recycle_root")?{
  None=>ensure!(!table("remote_recycle_root")?&&!table("remote_recycle_directory")?,"recycle owned-root schema unknown"),
  Some(1)=>{let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_recycle_root WHERE scope=?1 AND (owner<>?2 OR phase<2)) OR EXISTS(SELECT 1 FROM remote_recycle_directory WHERE scope=?1 AND (owner<>?2 OR phase<2))",params![scope,owner],|r|r.get(0))?;ensure!(!pending,"recycle root/directory unresolved");}
  Some(_)=>anyhow::bail!("recycle root schema unknown"),
 }
 match module("remote_history_group_origin")?{
  None=>ensure!(!table("remote_history_group_origin")?,"recycle group origin schema unknown"),
  Some(1)=>{},
  Some(_)=>anyhow::bail!("recycle group origin schema unknown"),
 }
 match module("remote_history_reactivation_projection")?{
  None=>{ensure!(!table("remote_history_reactivation_projection")?,"reactivation projection schema orphan");
   if module("remote_history_reactivation")?==Some(1){let old:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_reactivation WHERE scope=?1 AND phase=2)",[&scope],|r|r.get(0))?;ensure!(!old,"old reactivation projection lacks exact receipt");}
  },
  Some(1)=>{let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_reactivation_projection WHERE scope=?1 AND (owner<>?2 OR projected IS NULL)) OR EXISTS(SELECT 1 FROM remote_history_reactivation a LEFT JOIN remote_history_reactivation_projection p ON p.scope=a.scope AND p.op=a.op WHERE a.scope=?1 AND a.phase=2 AND p.op IS NULL)",params![scope,owner],|r|r.get(0))?;ensure!(!pending,"reactivation index projection unresolved");},
  Some(_)=>anyhow::bail!("reactivation projection schema unknown"),
 }
 match module("remote_history_reactivation")?{
  None=>ensure!(!table("remote_history_reactivation")?&&!table("remote_history_reactivation_member")?&&!table("remote_history_reactivation_result")?,"reactivation schema unknown"),
  Some(1)=>{let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_reactivation WHERE scope=?1 AND (owner<>?2 OR phase<2))",params![scope,owner],|r|r.get(0))?;ensure!(!pending,"history reactivation unresolved");}
  Some(_)=>anyhow::bail!("reactivation schema unknown"),
 }
 match module("remote_history_recycle_group")?{
  None=>ensure!(!table("remote_history_recycle_group")?&&!table("remote_history_group_member")?,"history group schema unknown"),
  Some(1)=>{
   let pending:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recycle_group WHERE scope=?1 AND (owner<>?2 OR phase IN(0,3,5)))",params![scope,owner],|r|r.get(0))?;
   ensure!(!pending,"history recycle group pending or owner differs");
  }
  Some(_)=>anyhow::bail!("history group schema unknown"),
 }
 Ok(())
}

/// Canonical noncreating gate for readiness, policy transition and probe arm.
pub(crate) const PROBE_SCHEMA_SQL:&str="CREATE TABLE remote_owned_capability_probe(scope TEXT NOT NULL,owner TEXT NOT NULL,confirmation TEXT NOT NULL,op TEXT NOT NULL,plan BLOB NOT NULL,phase INTEGER NOT NULL,dir_id TEXT,result BLOB,result_b3 TEXT,PRIMARY KEY(scope,confirmation),UNIQUE(scope,op),CHECK(phase IN (1,2))) WITHOUT ROWID";
pub(crate) fn require_probe_ledger_settled(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<()>{
 ensure!(scope!=[0;32]&&owner!=[0;32],"capability probe scope absent");
 require_root_activation_settled(conn,scope,owner)?;
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module='remote_owned_capability_probe'",[],|r|r.get(0)).optional()?;
 let ddl:Option<String>=conn.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name='remote_owned_capability_probe'",[],|r|r.get(0)).optional()?;
 if version.is_none(){
  ensure!(ddl.is_none()&&!conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name GLOB 'remote_owned_capability_probe*')",[],|r|r.get::<_,bool>(0))?,"owned capability probe orphan evidence");return Ok(())
 }
 ensure!(version==Some(1)&&ddl.as_deref()==Some(PROBE_SCHEMA_SQL),"owned capability probe schema unknown");
 let scope_text=hex(scope);let owner_text=hex(owner);
 let mut stmt=conn.prepare("SELECT scope,owner,confirmation,op,CASE WHEN length(plan)<=131072 THEN plan END,phase,dir_id,CASE WHEN length(result)<=131072 THEN result END,result_b3 FROM remote_owned_capability_probe")?;
 let mut rows=stmt.query([])?;
 while let Some(r)=rows.next()?{
  let observed_scope:String=r.get(0)?;let observed_owner:String=r.get(1)?;
  ensure!(observed_scope==scope_text&&observed_owner==owner_text&&r.get::<_,i64>(5)?==2,"owned capability probe unresolved or foreign");
  let confirmation:String=r.get(2)?;let op:String=r.get(3)?;
  ensure!(confirmation.len()==64&&confirmation.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&op_id(&op),"owned capability probe key encoding");
  let confirmation:[u8;32]=::hex::decode(confirmation)?.try_into().map_err(|_|anyhow::anyhow!("owned capability probe confirmation extent"))?;
  let plan:Vec<u8>=r.get::<_,Option<Vec<u8>>>(4)?.context("owned capability probe plan missing or oversized")?;
  let dir_id:String=r.get::<_,Option<String>>(6)?.context("owned capability probe directory identity missing")?;
  ensure!(identity(&dir_id),"owned capability probe directory identity");
  let result:Vec<u8>=r.get::<_,Option<Vec<u8>>>(7)?.context("owned capability probe result missing or oversized")?;
  let proof:String=r.get::<_,Option<String>>(8)?.context("owned capability probe proof missing")?;
  let expected=blake3::hash(&serde_json::to_vec(&("CS/owned-capability-probe/v1",scope,owner,confirmation,&op,&plan,&result))?);
  ensure!(expected.to_hex().as_str()==proof,"owned capability probe terminal digest mismatch");
 }
 Ok(())
}

/// Read-only persisted root observations. Absence of a row is NEVER proof
/// of physical namespace absence or a capability. Incomplete/foreign roots
/// remain HOLD; this does not initialize schema, adopt by path, or open a
/// writable HistoryJournal. Caller must check actual provider root/markers.
pub(crate) struct PersistedManagementRoots {
 pub(crate) history:Option<ScopeProof>,
 pub(crate) trash:Option<TrashRootProof>,
}
pub(crate) fn inspect_persisted_management_roots(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<PersistedManagementRoots>{
 ensure!(scope!=[0;32]&&owner!=[0;32],"management inspection scope absent");
 require_history_policy_transition_settled(conn,scope,owner)?;
 inspect_runtime_persisted_management_roots(conn,scope,owner)
}
/// Read-only before restart projection reconciliation. Exact owner/root rows
/// and capability ledger settle remain mandatory; ordinary operation phase
/// is separately resolved before any normal scan or dispatch. No policy CAS.
pub(crate) fn inspect_runtime_persisted_management_roots(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<PersistedManagementRoots>{
 ensure!(scope!=[0;32]&&owner!=[0;32],"management runtime inspection scope absent");
 require_probe_ledger_settled(conn,scope,owner)?;
 fn row<T:DeserializeOwned+Serialize>(conn:&Connection,module:&str,table:&str,sql:&str,scope:[u8;32],owner:[u8;32])->Result<Option<T>>{
  let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[module],|r|r.get(0)).optional()?;
  let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",[table],|r|r.get(0))?;
  if version.is_none(){ensure!(!exists,"management root schema orphan");return Ok(None)}
  ensure!(version==Some(1)&&exists,"management root schema unqualified");
  let mut stmt=conn.prepare(sql)?;
  let mut rows=stmt.query([])?;
  let Some(r)=rows.next()? else{return Ok(None)};
  let row_scope:String=r.get(0)?;let row_owner:String=r.get(1)?;let phase:i64=r.get(2)?;
  ensure!(row_scope==hex(scope)&&row_owner==hex(owner)&&phase==2,"persisted management root scope/owner/phase differs");
  let raw:Vec<u8>=r.get::<_,Option<Vec<u8>>>(3)?.context("management root proof absent or oversized")?;
  let b3:String=r.get::<_,Option<String>>(4)?.context("management root digest absent")?;
  ensure!(rows.next()?.is_none(),"multiple persisted management roots");
  Ok(Some(decode(&raw,&b3)?))
 }
 let history=row(conn,MODULE,"remote_history_root",
  "SELECT scope,owner,phase,CASE WHEN length(proof)<=131072 THEN proof END,CASE WHEN length(proof_b3)=64 THEN proof_b3 END FROM remote_history_root LIMIT 2",scope,owner)?;
 let trash=row(conn,"remote_recycle_root","remote_recycle_root",
  "SELECT scope,owner,phase,CASE WHEN length(proof)<=131072 THEN proof END,CASE WHEN length(proof_b3)=64 THEN proof_b3 END FROM remote_recycle_root LIMIT 2",scope,owner)?;
 Ok(PersistedManagementRoots{history,trash})
}

impl HistoryJournal{
 /// Use a real application-scoped state.db connection only. Opening does
 /// not create/adopt the remote .cloudsync-history folder.
 /// Noncreating explicit owner command route. Active owner has already
 /// installed schema. No recovery, CREATE, or migrations during preview.
 pub(crate) fn open_for_settled_command(conn:Connection,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32],"history owner scope absent");
  require_history_policy_transition_settled(&conn,scope,owner)?;
  let present:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module=?1 AND version=1)",[MODULE],|r|r.get(0))?;
  ensure!(present,"active history command schema absent");Ok(Self{conn,scope,owner})
 }
 pub(crate) fn open(mut conn:Connection,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(scope!=[0;32]&&owner!=[0;32],"history owner/scope missing");
  cloudsync_workspace_state::ensure_schema(&mut conn,MODULE,1,|tx|{
   tx.execute_batch("CREATE TABLE remote_history_root(
      scope TEXT PRIMARY KEY,owner TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2),
      reserve BLOB NOT NULL,reserve_b3 TEXT NOT NULL,proof BLOB,proof_b3 TEXT,
      CHECK((proof IS NULL)=(proof_b3 IS NULL)),CHECK((phase=2)=(proof IS NOT NULL))
    ) WITHOUT ROWID;
    CREATE TABLE remote_history_intent(
      scope TEXT NOT NULL,op TEXT NOT NULL,logical_guard TEXT NOT NULL,path_guard TEXT NOT NULL,archive_guard TEXT NOT NULL,
      raw BLOB NOT NULL,b3 TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 5),
      archive BLOB,archive_b3 TEXT,move_proof TEXT,final_proof TEXT,PRIMARY KEY(scope,op),
      CHECK((archive IS NULL)=(archive_b3 IS NULL)),CHECK((archive IS NULL)=(move_proof IS NULL)),CHECK((phase BETWEEN 2 AND 4)=(archive IS NOT NULL)),
      CHECK((phase IN(4,5))=(final_proof IS NOT NULL))
    ) WITHOUT ROWID;
    CREATE UNIQUE INDEX remote_history_active_logical ON remote_history_intent(scope,logical_guard) WHERE phase<4;
    CREATE UNIQUE INDEX remote_history_active_path ON remote_history_intent(scope,path_guard) WHERE phase<4;
    CREATE UNIQUE INDEX remote_history_active_archive ON remote_history_intent(scope,archive_guard) WHERE phase<4;
    CREATE TABLE remote_history_archive(
      scope TEXT NOT NULL,object_id TEXT NOT NULL,archive_guard TEXT NOT NULL,logical_guard TEXT NOT NULL,unix_ms INTEGER NOT NULL,
      raw BLOB NOT NULL,b3 TEXT NOT NULL,purged INTEGER NOT NULL DEFAULT 0 CHECK(purged IN(0,1)),
      PRIMARY KEY(scope,archive_guard)
    ) WITHOUT ROWID;
    CREATE UNIQUE INDEX remote_history_live_object ON remote_history_archive(scope,object_id) WHERE purged=0;
    CREATE TABLE remote_history_purge(
      scope TEXT NOT NULL,op TEXT NOT NULL,archive_guard TEXT NOT NULL,raw BLOB NOT NULL,b3 TEXT NOT NULL,
      phase INTEGER NOT NULL CHECK(phase IN(0,1,2)),final_proof TEXT,PRIMARY KEY(scope,op),
      CHECK((phase=2)=(final_proof IS NOT NULL))
    ) WITHOUT ROWID;
    CREATE UNIQUE INDEX remote_history_active_purge ON remote_history_purge(scope,archive_guard) WHERE phase<2;")?;Ok(())
  })?;
  cloudsync_workspace_state::ensure_schema(&mut conn,"remote_history_directory",1,|tx|{tx.execute_batch("CREATE TABLE remote_history_directory(
      scope TEXT NOT NULL,path_guard TEXT NOT NULL,relative TEXT NOT NULL,parent_id TEXT NOT NULL,
      phase INTEGER NOT NULL CHECK(phase IN(0,1,2)),directory_id TEXT,
      PRIMARY KEY(scope,path_guard),CHECK((phase=2)=(directory_id IS NOT NULL))
    ) WITHOUT ROWID;
    CREATE UNIQUE INDEX remote_history_directory_id ON remote_history_directory(scope,directory_id) WHERE phase=2;")?;Ok(())})?;
  crate::remote_history_logical_identity::ensure_schema(&mut conn)?;
  group::ensure_group_schema(&mut conn)?;
  restore_projection::ensure_schema(&mut conn)?;
  local_native::ensure_schema(&mut conn)?;
  trash::ensure_trash_schema(&mut conn)?;
  flow::ensure_workflow_schema(&mut conn)?;
  cloudsync_workspace_state::ensure_schema(&mut conn,"remote_history_logical_index",1,|tx|{tx.execute_batch("CREATE INDEX remote_history_logical_order ON remote_history_archive(scope,logical_guard,unix_ms);")?;Ok(())})?;
  let mut journal=Self{conn,scope,owner};
  // Recovery is local metadata settlement of verified, previously positive
  // provider receipts only. No remote request or new operation authority.
  recycle_flow::positive_recovery::recover_after_open(&mut journal)?;
  Ok(journal)
 }
 pub(crate) fn reserve_root(&mut self,root_id:&str,marker_nonce:&str)->Result<()>{
  ensure!(identity(root_id)&&op_id(marker_nonce),"history fresh root reservation invalid");
  let(raw,b3)=canonical(&(root_id,marker_nonce))?;
  // Caller has proved reserved remote path absent. Do not accept a
  // pre-existing root or replay a reserved root creation under another owner.
  self.conn.execute("INSERT INTO remote_history_root(scope,owner,phase,reserve,reserve_b3) VALUES(?1,?2,0,?3,?4)",params![hex(self.scope),hex(self.owner),raw,b3])?;Ok(())
 }
 pub(crate) fn arm_root_create(&mut self,root_id:&str,marker_nonce:&str)->Result<FreshHistoryRootReservation>{
  let(raw,b3)=canonical(&(root_id,marker_nonce))?;
  ensure!(self.conn.execute("UPDATE remote_history_root SET phase=1 WHERE scope=?1 AND owner=?2 AND phase=0 AND reserve=?3 AND reserve_b3=?4",params![hex(self.scope),hex(self.owner),raw,b3])?==1,"history root arm refused");Ok(FreshHistoryRootReservation{scope:self.scope,owner:self.owner,root_id:root_id.to_owned(),marker_nonce:marker_nonce.to_owned()})
 }
 pub(crate) fn verify_created_root(&mut self,token:FreshHistoryRootReservation,proof:&ScopeProof)->Result<()>{
  ensure!(token.scope==self.scope&&token.owner==self.owner,"history root reservation owner changed");
  self.reconcile_created_root(&token.root_id,&token.marker_nonce,proof)
 }
 /// Exact readback reconciliation of previously armed root create, never a
 /// second create. Adapter must verify the authentic expected marker+root.
 pub(crate) fn reconcile_created_root(&mut self,root_id:&str,marker_nonce:&str,proof:&ScopeProof)->Result<()>{
  proof.validate()?;ensure!(proof.root_id==root_id,"history root changed");
  let(raw,b3)=canonical(&(root_id,marker_nonce))?;let(pr,pb)=canonical(proof)?;
  ensure!(self.conn.execute("UPDATE remote_history_root SET phase=2,proof=?5,proof_b3=?6 WHERE scope=?1 AND owner=?2 AND phase=1 AND reserve=?3 AND reserve_b3=?4",params![hex(self.scope),hex(self.owner),raw,b3,pr,pb])?==1,"history root verify refused");Ok(())
 }
 pub(crate) fn require_owned_root(&self,proof:&ScopeProof)->Result<()>{self.read_view().require_owned_root(proof)}
 fn directory_parent(&self,proof:&ScopeProof,relative:&str,parent_id:&str)->Result<()>{self.read_view().directory_parent(proof,relative,parent_id)}
 pub(crate) fn reserve_directory(&mut self,proof:&ScopeProof,relative:&str,parent_id:&str)->Result<()>{
  self.directory_parent(proof,relative,parent_id)?;
  // Actual adapter must have proved absent under that specific held parent.
  // INSERT only; an unknown existing row/folder cannot be adopted/replayed.
  self.conn.execute("INSERT INTO remote_history_directory(scope,path_guard,relative,parent_id,phase) VALUES(?1,?2,?3,?4,0)",params![hex(self.scope),relative.to_lowercase(),relative,parent_id])?;Ok(())
 }
 pub(crate) fn arm_directory_create(&mut self,proof:&ScopeProof,relative:&str,parent_id:&str)->Result<HistoryDirectoryReservation>{
  self.directory_parent(proof,relative,parent_id)?;
  ensure!(self.conn.execute("UPDATE remote_history_directory SET phase=1 WHERE scope=?1 AND path_guard=?2 AND relative=?3 AND parent_id=?4 AND phase=0",params![hex(self.scope),relative.to_lowercase(),relative,parent_id])?==1,"history directory create arm refused");
  Ok(HistoryDirectoryReservation{scope:self.scope,owner:self.owner,relative:relative.into(),parent_id:parent_id.into()})
 }
 pub(crate) fn verify_created_directory(&mut self,proof:&ScopeProof,ticket:HistoryDirectoryReservation,directory_id:&str)->Result<()>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner,"history directory ticket owner differs");
  self.reconcile_created_directory(proof,&ticket.relative,&ticket.parent_id,directory_id)
 }
 /// Actual adapter must establish exact create receipt (or definitive native
 /// operation-specific reconciliation evidence). Merely finding a folder at
 /// the proposed path after crash does NOT prove our directory was created.
 pub(crate) fn reconcile_created_directory(&mut self,proof:&ScopeProof,relative:&str,parent_id:&str,directory_id:&str)->Result<()>{
  self.directory_parent(proof,relative,parent_id)?;
  ensure!(identity(directory_id)&&directory_id!=parent_id&&directory_id!=proof.root_id&&directory_id!=proof.history_folder_id&&directory_id!=proof.marker_id,"history created directory identity invalid");
  ensure!(self.conn.execute("UPDATE remote_history_directory SET phase=2,directory_id=?5 WHERE scope=?1 AND path_guard=?2 AND relative=?3 AND parent_id=?4 AND phase=1",params![hex(self.scope),relative.to_lowercase(),relative,parent_id,directory_id])?==1,"history directory verify CAS refused");Ok(())
 }
 pub(crate) fn require_directory(&self,proof:&ScopeProof,relative:&str,directory_id:&str,parent_id:&str)->Result<()>{self.read_view().require_directory(proof,relative,directory_id,parent_id)}
 /// Actual owner already holds and verifies committed native/member proof.
 /// No automatic adoption, no admission from a path-only watcher event.
 pub(crate) fn admit_committed_identity(&mut self,member:crate::remote_history_logical_identity::PublishedMember,admission:crate::remote_history_logical_identity::NewIdentityAdmission)->Result<crate::remote_history_logical_identity::LogicalIdentity>{
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let result=crate::remote_history_logical_identity::enroll(&tx,self.scope,self.owner,member,admission)?;
  tx.commit()?;Ok(result)
 }
 pub(crate) fn observe_committed_identity(&self,member:&crate::remote_history_logical_identity::PublishedMember)->Result<Option<crate::remote_history_logical_identity::LogicalIdentity>>{
  crate::remote_history_logical_identity::lookup_live(&self.conn,self.scope,self.owner,member)
 }
 /// Read-only actual native held membership observation. Durable publication
 /// proof remains immutable; the distinct actual observation proof is checked
 /// only for exact semantic equivalence under the same owner and scope.
 pub(crate) fn reobserve_committed_ordinary_identity(&self,actual:&crate::remote_history_transport::OrdinaryStoredMember)->Result<Option<crate::remote_history_logical_identity::LogicalIdentity>>{
  ensure!(actual.scope()==self.scope&&actual.owner()==self.owner,"ordinary reobservation owner/scope mismatch");
  crate::remote_history_logical_identity::reobserve_live(&self.conn,self.scope,self.owner,&actual.published_member()?)
 }
 pub(crate) fn reserve_archive(&mut self,proof:&ScopeProof,cap:&QualifiedHistoryMove,op:&str,intent:&ArchiveIntent)->Result<()>{
  self.require_owned_root(proof)?;cap.require_scope(self.scope)?;intent.validate()?;ensure!(op_id(op),"history op invalid");
  if let Some((parent,_))=intent.original_relative.rsplit_once('/'){
   let exact:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_directory WHERE scope=?1 AND path_guard=?2 AND relative=?3 AND phase=2)",params![hex(self.scope),parent.to_lowercase(),parent],|r|r.get(0))?;
   ensure!(exact,"history archive parent not durably owned");
  }
  let(raw,b3)=canonical(intent)?;let scope=hex(self.scope);let logical=hex(intent.logical_id);let archive=intent.archive_relative.to_lowercase();
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  flow::require_no_pending_projection(&tx,self.scope,self.owner,&intent.original_relative)?;
  crate::remote_history_logical_identity::require_ordinary_version(&tx,self.scope,self.owner,intent.logical_id,&intent.original_relative,&intent.old_id,&intent.old_version,intent.stored_bytes,crate::remote_history_logical_identity::IdentityState::Live)?;
  let occupied:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_archive WHERE scope=?1 AND archive_guard=?2) OR EXISTS(SELECT 1 FROM remote_history_reactivation WHERE scope=?1 AND target_guard=?2 AND phase<2)",params![scope,archive],|r|r.get(0))?;
  ensure!(!occupied,"history archive name already reserved in durable history");
  let purging:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_purge p JOIN remote_history_archive a
   ON p.scope=a.scope AND p.archive_guard=a.archive_guard WHERE p.scope=?1 AND a.logical_guard=?2 AND p.phase<2)",params![scope,logical],|r|r.get(0))?;
  ensure!(!purging,"history purge pending for logical file; retain");
  let grouped:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_recycle_group WHERE scope=?1 AND logical_guard=?2 AND phase IN(0,1,3,5))",params![scope,logical],|r|r.get(0))?;
  ensure!(!grouped,"history recycle group owns logical file; retain");


  tx.execute("INSERT INTO remote_history_intent(scope,op,logical_guard,path_guard,archive_guard,raw,b3,phase) VALUES(?1,?2,?3,?4,?5,?6,?7,0)",params![scope,op,logical,intent.original_relative.to_lowercase(),archive,raw,b3])?;tx.commit()?;Ok(())
 }
 fn advance(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,from:ArchivePhase,to:ArchivePhase,final_proof:Option<[u8;32]>)->Result<()>{
  self.require_owned_root(proof)?;let(raw,b3)=canonical(intent)?;
  ensure!(final_proof.is_none_or(|v|v!=[0;32]),"empty history final proof");
  ensure!(self.conn.execute("UPDATE remote_history_intent SET phase=?5,final_proof=?6 WHERE scope=?1 AND op=?2 AND raw=?3 AND b3=?4 AND phase=?7",params![hex(self.scope),op,raw,b3,to as i64,final_proof.map(hex),from as i64])?==1,"history phase CAS refused");Ok(())
 }
 pub(crate) fn arm_archive(&mut self,proof:&ScopeProof,cap:&QualifiedHistoryMove,op:&str,intent:&ArchiveIntent)->Result<ArmedHistoryMove>{
  cap.require_scope(self.scope)?;
  crate::remote_history_logical_identity::require_ordinary_version(&self.conn,self.scope,self.owner,intent.logical_id,&intent.original_relative,&intent.old_id,&intent.old_version,intent.stored_bytes,crate::remote_history_logical_identity::IdentityState::Live)?;
  self.advance(proof,op,intent,ArchivePhase::Prepared,ArchivePhase::MoveArmed,None)?;
  Ok(ArmedHistoryMove{scope:self.scope,owner:self.owner,op:op.to_owned(),intent:intent.clone()})
 }
 pub(crate) fn definite_no_move(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,positive_no_move:[u8;32])->Result<()>{
  self.advance(proof,op,intent,ArchivePhase::MoveArmed,ArchivePhase::DefiniteNoMove,Some(positive_no_move))
 }
 /// Actual adapter readback proves the original exact version moved to
 /// the immutable archive (not a second copy). Record archive + phase atomically.
 pub(crate) fn record_archive(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,receipt:&ArchivedVersion,native_move_proof:[u8;32])->Result<()>{
  self.require_owned_root(proof)?;ensure!(intent.matches(receipt)&&native_move_proof!=[0;32],"history archive readback differs");
  let(raw,b3)=canonical(intent)?;let(ar,ab)=canonical(receipt)?;let scope=hex(self.scope);
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  ensure!(tx.execute("UPDATE remote_history_intent SET phase=2,archive=?5,archive_b3=?6,move_proof=?7 WHERE scope=?1 AND op=?2 AND raw=?3 AND b3=?4 AND phase=1",params![scope,op,raw,b3,ar,ab,hex(native_move_proof)])?==1,"history archive readback CAS refused");
  tx.execute("INSERT INTO remote_history_archive(scope,object_id,archive_guard,logical_guard,unix_ms,raw,b3) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![scope,receipt.object_id,receipt.archive_relative.to_lowercase(),hex(receipt.logical_id),receipt.unix_ms,ar,ab])?;
  tx.commit()?;Ok(())
 }
 pub(crate) fn arm_new_mutation(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent)->Result<()>{
  self.advance(proof,op,intent,ArchivePhase::ArchivedVerified,ArchivePhase::MutationArmed,None)
 }
 pub(crate) fn settle_new_mutation(&mut self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent,verified_receipt:[u8;32])->Result<()>{
  self.advance(proof,op,intent,ArchivePhase::MutationArmed,ArchivePhase::Settled,Some(verified_receipt))
 }
 pub(crate) fn phase(&self,proof:&ScopeProof,op:&str,intent:&ArchiveIntent)->Result<ArchivePhase>{
  self.require_owned_root(proof)?;
  let(raw,b3,phase):(Vec<u8>,String,i64)=self.conn.query_row("SELECT raw,b3,phase FROM remote_history_intent WHERE scope=?1 AND op=?2",params![hex(self.scope),op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
  ensure!(&decode::<ArchiveIntent>(&raw,&b3)?==intent,"history pending intent identity differs");ArchivePhase::decode(phase)
 }
 /// No automatic physical delete. Caller first builds exact complete live
 /// inventory and chooses retention or confirmed purge. Off does not prevent GC.
 /// Durable metadata-only census, NOT a remote listing or identity proof.
 /// Actual adapter must compare every exact record with complete actual owned
 /// directory census, current marker and remote IDs/versions before using the
 /// common HistoryInventory. Any in-flight mutation or directory create
 /// blocks a complete result; unknown cannot become an empty purge preview.
 pub(crate) fn archive_metadata_census(&self,proof:&ScopeProof)->Result<(u64,Vec<ArchivedVersion>)>{
  let tx=self.conn.unchecked_transaction()?;
  let view=HistoryReadView{conn:&tx,scope:self.scope,owner:self.owner};
  let records=view.archive_metadata_census(proof)?;
  tx.commit()?;Ok(records)
 }
 /// Complete durable records for one actual logical ID only. Used only by
 /// automatic cap after a confirmed new publication, never clear-all/preview
 /// claiming the complete workspace. No full-table body/path enumeration.
 pub(crate) fn archive_logical_metadata_census(&self,proof:&ScopeProof,logical_id:[u8;32])->Result<(u64,Vec<ArchivedVersion>)>{
  self.require_owned_root(proof)?;ensure!(logical_id!=[0;32],"history logical identity absent");
  let scope=hex(self.scope);let logical=hex(logical_id);let tx=self.conn.unchecked_transaction()?;
  let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND logical_guard=?2 AND phase<4)
   OR EXISTS(SELECT 1 FROM remote_history_purge p JOIN remote_history_archive a ON p.scope=a.scope AND p.archive_guard=a.archive_guard WHERE p.scope=?1 AND a.logical_guard=?2 AND p.phase<2)
   OR EXISTS(SELECT 1 FROM remote_history_recycle_group WHERE scope=?1 AND logical_guard=?2 AND phase IN(0,1,3,5))",params![scope,logical],|r|r.get(0))?;
  ensure!(!pending,"logical history mutation/group unresolved");
  let sequence:u64=tx.query_row("SELECT 1+count(*) FROM remote_history_archive WHERE scope=?1 AND logical_guard=?2",params![scope,logical],|r|r.get(0))?;
  let records={let mut stmt=tx.prepare("SELECT raw,b3 FROM remote_history_archive WHERE scope=?1 AND logical_guard=?2 AND purged=0 ORDER BY unix_ms,archive_guard")?;
   let rows=stmt.query_map(params![scope,logical],|r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,String>(1)?)))?;
   let mut records=Vec::new();for row in rows{let(r,b)=row?;let v:ArchivedVersion=decode(&r,&b)?;ensure!(v.logical_id==logical_id,"logical history record drift");records.push(v);}records};
  tx.commit()?;Ok((sequence,records))
 }
 pub(crate) fn reserve_purge(&mut self,proof:&ScopeProof,cap:&QualifiedPermanentDelete,op:&str,record:&ArchivedVersion)->Result<()>{
  self.require_owned_root(proof)?;cap.require_scope(self.scope)?;ensure!(op_id(op),"history purge op invalid");
  let scope=hex(self.scope);let archive=record.archive_relative.to_lowercase();let(raw,b3)=canonical(record)?;
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let pending:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_intent WHERE scope=?1 AND logical_guard=?2 AND phase<4)",params![scope,hex(record.logical_id)],|r|r.get(0))?;
  ensure!(!pending,"history source mutation unknown; retain archive");
  let grouped:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_group_member m JOIN remote_history_recycle_group g ON m.scope=g.scope AND m.op=g.op WHERE m.scope=?1 AND m.archive_guard=?2 AND g.phase IN(0,1,3,5))",params![scope,archive],|r|r.get(0))?;
  ensure!(!grouped,"history archive belongs to current recycle group");

  let saved:Option<(Vec<u8>,String)>=tx.query_row("SELECT raw,b3 FROM remote_history_archive WHERE scope=?1 AND archive_guard=?2 AND purged=0",params![scope,archive],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
  ensure!(saved.as_ref().is_some_and(|(a,b)|a==&raw&&b==&b3),"history purge exact record not owned");
  tx.execute("INSERT INTO remote_history_purge(scope,op,archive_guard,raw,b3,phase) VALUES(?1,?2,?3,?4,?5,0)",params![scope,op,archive,raw,b3])?;tx.commit()?;Ok(())
 }
 pub(crate) fn arm_purge(&mut self,proof:&ScopeProof,cap:&QualifiedPermanentDelete,op:&str,record:&ArchivedVersion)->Result<ArmedPermanentPurge>{
  self.require_owned_root(proof)?;cap.require_scope(self.scope)?;let(raw,b3)=canonical(record)?;
  ensure!(self.conn.execute("UPDATE remote_history_purge SET phase=1 WHERE scope=?1 AND op=?2 AND raw=?3 AND b3=?4 AND phase=0",params![hex(self.scope),op,raw,b3])?==1,"history purge dispatch CAS refused");Ok(ArmedPermanentPurge{scope:self.scope,owner:self.owner,op:op.to_owned(),record:record.clone()})
 }
 pub(crate) fn confirm_permanent_purge(&mut self,proof:&ScopeProof,op:&str,record:&ArchivedVersion,exact_absence_proof:[u8;32])->Result<()>{
  self.require_owned_root(proof)?;ensure!(exact_absence_proof!=[0;32],"permanent deletion proof missing");
  let(raw,b3)=canonical(record)?;let scope=hex(self.scope);let archive=record.archive_relative.to_lowercase();
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  ensure!(tx.execute("UPDATE remote_history_purge SET phase=2,final_proof=?5 WHERE scope=?1 AND op=?2 AND raw=?3 AND b3=?4 AND phase=1",params![scope,op,raw,b3,hex(exact_absence_proof)])?==1,"history purge acknowledgement CAS refused");
  ensure!(tx.execute("UPDATE remote_history_archive SET purged=1 WHERE scope=?1 AND archive_guard=?2 AND raw=?3 AND b3=?4 AND purged=0",params![scope,archive,raw,b3])?==1,"history purge identity drift");
  tx.commit()?;Ok(())
 }
}

/// Generation-1 policy owns all management modules in this state. Missing
/// policy is not proof of freshness when any durable related evidence exists.
/// Noncreating: no schema initialisation, no payload observation.
pub(crate) fn require_no_remote_management_evidence_for_policy_seed(conn:&Connection)->Result<()>{
 let has_schema:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_versions')",[],|r|r.get(0))?;
 if has_schema{
  let module:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module GLOB 'remote_history*' OR module GLOB 'remote_recycle*' OR module GLOB 'remote_delete_delay*' OR module GLOB 'remote_owned_capability_probe*')",[],|r|r.get(0))?;
  ensure!(!module,"existing history/recycle policy evidence; fresh seed refused");
 }
 let orphan:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name GLOB 'remote_history*' OR name GLOB 'remote_recycle*' OR name GLOB 'remote_delete_delay*' OR name GLOB 'remote_owned_capability_probe*')",[],|r|r.get(0))?;
 ensure!(!orphan,"existing or orphan management metadata; fresh policy seed refused");Ok(())
}

#[cfg(test)]
#[test]
fn persisted_management_roots_inspection_never_creates_and_holds_foreign_or_armed()->Result<()>{
 let d=tempfile::tempdir()?;let scope=[91;32];let owner=[92;32];
 let conn=cloudsync_workspace_state::open(d.path())?;
 let before:i64=conn.query_row("SELECT count(*) FROM schema_versions",[],|r|r.get(0))?;
 let empty=inspect_persisted_management_roots(&conn,scope,owner)?;
 assert!(empty.history.is_none()&&empty.trash.is_none());
 assert_eq!(conn.query_row("SELECT count(*) FROM schema_versions",[],|r|r.get::<_,i64>(0))?,before);
 let mut journal=HistoryJournal::open(conn,scope,owner)?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_root("synthetic-remote-root",nonce)?;
 assert!(inspect_persisted_management_roots(&journal.conn,scope,owner).is_err());
 let ticket=journal.arm_root_create("synthetic-remote-root",nonce)?;
 assert!(inspect_persisted_management_roots(&journal.conn,scope,owner).is_err());
 // Metadata fixture only; a transport must independently observe the real
 // root/marker before accepting this persisted proof.
 let proof=ScopeProof{root_id:"synthetic-remote-root".into(),history_folder_id:"synthetic-history".into(),
  marker_id:"synthetic-marker".into(),marker_version:"synthetic-version".into(),marker_b3:[93;32]};
 journal.verify_created_root(ticket,&proof)?;
 let recovered=inspect_persisted_management_roots(&journal.conn,scope,owner)?;
 assert_eq!(recovered.history.as_ref(),Some(&proof));assert!(recovered.trash.is_none());
 assert!(inspect_persisted_management_roots(&journal.conn,[94;32],owner).is_err());
 assert!(inspect_persisted_management_roots(&journal.conn,scope,[95;32]).is_err());
 Ok(())
}

#[cfg(test)]
#[test]
fn probe_evidence_cannot_seed_or_pass_pending_management_policy()->Result<()>{
 let d=tempfile::tempdir()?;let mut conn=cloudsync_workspace_state::open(d.path())?;
 assert!(require_no_remote_management_evidence_for_policy_seed(&conn).is_ok());
 conn.execute_batch("CREATE TABLE remote_owned_capability_probe (orphan INTEGER)")?;
 assert!(require_no_remote_management_evidence_for_policy_seed(&conn).is_err());
 assert!(inspect_persisted_management_roots(&conn,[1;32],[2;32]).is_err());
 Ok(())
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum EnrolledManagementRoot{History(ScopeProof),Trash(TrashRootProof)}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub(crate) enum OwnedRootKind{History,Trash}
/// Durable activation fence, separate from probe observation and policy state.
/// At most one root enrollment may consume an exact positive probe receipt.
/// Unknown arm never reissues; marker verification remains the existing
/// single-use root-create protocol.
const ACTIVATION_MODULE:&str="remote_owned_capability_probe_activation";
const ACTIVATION_SQL:&str="CREATE TABLE remote_owned_capability_probe_activation(scope TEXT NOT NULL,owner TEXT NOT NULL,probe TEXT NOT NULL,confirmation TEXT NOT NULL,plan BLOB NOT NULL,plan_b3 TEXT NOT NULL,phase INTEGER NOT NULL,receipt BLOB,receipt_b3 TEXT,active BLOB,active_b3 TEXT,PRIMARY KEY(scope,probe),UNIQUE(scope,confirmation),CHECK(phase IN(1,2)),CHECK((phase=2)=(receipt IS NOT NULL)),CHECK((receipt IS NULL)=(receipt_b3 IS NULL)),CHECK((active IS NULL)=(active_b3 IS NULL)),CHECK(active IS NULL OR phase=2)) WITHOUT ROWID";
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RootEnrollmentPlan{
 kind:OwnedRootKind,root_id:String,readiness:[u8;32],probe:[u8;32],confirmation:[u8;32],marker_nonce:String,
}
pub(crate) struct ArmedRootEnrollment{scope:[u8;32],owner:[u8;32],plan:RootEnrollmentPlan}
impl ArmedRootEnrollment{
 pub(crate) fn marker_nonce(&self)->&str{&self.plan.marker_nonce}
}
pub(crate) struct RootEnrollmentOutcome{scope:[u8;32],owner:[u8;32],plan:RootEnrollmentPlan,root:EnrolledManagementRoot,proof:[u8;32],probe:[u8;32]}
impl RootEnrollmentOutcome{
 pub(crate) fn root(&self)->&EnrolledManagementRoot{&self.root}
 pub(crate) fn proof(&self)->[u8;32]{self.proof}
 pub(crate) fn probe_proof(&self)->[u8;32]{self.probe}
}
fn require_root_activation_settled(conn:&Connection,scope:[u8;32],owner:[u8;32])->Result<()>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[ACTIVATION_MODULE],|r|r.get(0)).optional()?;
 let ddl:Option<String>=conn.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",[ACTIVATION_MODULE],|r|r.get(0)).optional()?;
 if version.is_none(){ensure!(ddl.is_none(),"root enrollment orphan");return Ok(())}
 ensure!(version==Some(1)&&ddl.as_deref()==Some(ACTIVATION_SQL),"root enrollment schema unknown");
 let mut stmt=conn.prepare("SELECT scope,owner,probe,confirmation,plan,plan_b3,phase,receipt,receipt_b3 FROM remote_owned_capability_probe_activation")?;
 let mut rows=stmt.query([])?;
 while let Some(r)=rows.next()?{
  let s:String=r.get(0)?;let o:String=r.get(1)?;let p:String=r.get(2)?;let c:String=r.get(3)?;
  ensure!(s==hex(scope)&&o==hex(owner)&&r.get::<_,i64>(6)?==2,"root enrollment unresolved/foreign");
  let plan:RootEnrollmentPlan=decode(&r.get::<_,Vec<u8>>(4)?,&r.get::<_,String>(5)?)?;
  ensure!(p==hex(plan.probe)&&c==hex(plan.confirmation),"root enrollment plan binding changed");
  let root:EnrolledManagementRoot=decode(&r.get::<_,Vec<u8>>(7)?,&r.get::<_,String>(8)?)?;
  match root{EnrolledManagementRoot::History(proof)=>{ensure!(plan.kind==OwnedRootKind::History&&plan.root_id==proof.root_id,"history enrollment root differs");proof.validate()?;},
   EnrolledManagementRoot::Trash(proof)=>{ensure!(plan.kind==OwnedRootKind::Trash&&plan.root_id==proof.root_id,"trash enrollment root differs");}}
 }
 Ok(())
}
impl HistoryJournal{
 /// Must be called only after actual provider-specific probe result has been
 /// decoded/qualified and separate current owner confirmation consumed.
 pub(crate) fn arm_owned_root_enrollment(&mut self,kind:OwnedRootKind,root_id:&str,readiness:[u8;32],probe:[u8;32],confirmation:[u8;32])->Result<ArmedRootEnrollment>{
  ensure!(identity(root_id)&&readiness!=[0;32]&&probe!=[0;32]&&confirmation!=[0;32],"root enrollment confirmation absent");
  require_probe_ledger_settled(&self.conn,self.scope,self.owner)?;
  cloudsync_workspace_state::ensure_schema(&mut self.conn,ACTIVATION_MODULE,1,|tx|{tx.execute_batch(ACTIVATION_SQL)?;Ok(())})?;
  let nonce=uuid::Uuid::new_v4().simple().to_string();
  let plan=RootEnrollmentPlan{kind,root_id:root_id.into(),readiness,probe,confirmation,marker_nonce:nonce};
  let(raw,b3)=canonical(&plan)?;
  let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  require_probe_ledger_settled(&tx,self.scope,self.owner)?;
  let count:i64=tx.query_row("SELECT count(*) FROM remote_owned_capability_probe WHERE scope=?1 AND owner=?2 AND phase=2 AND result_b3=?3",params![hex(self.scope),hex(self.owner),hex(probe)],|r|r.get(0))?;
  ensure!(count==1,"exact terminal probe unavailable");
  tx.execute("INSERT INTO remote_owned_capability_probe_activation(scope,owner,probe,confirmation,plan,plan_b3,phase) VALUES(?1,?2,?3,?4,?5,?6,1)",params![hex(self.scope),hex(self.owner),hex(probe),hex(confirmation),raw,b3])?;
  tx.commit()?;Ok(ArmedRootEnrollment{scope:self.scope,owner:self.owner,plan})
 }
 pub(crate) fn settle_owned_root_enrollment(&mut self,ticket:ArmedRootEnrollment,root:EnrolledManagementRoot)->Result<RootEnrollmentOutcome>{
  ensure!(ticket.scope==self.scope&&ticket.owner==self.owner,"root enrollment scope changed");
  match &root{EnrolledManagementRoot::History(proof)=>{ensure!(ticket.plan.kind==OwnedRootKind::History&&ticket.plan.root_id==proof.root_id,"history enrollment root differs");self.require_owned_root(proof)?;},
   EnrolledManagementRoot::Trash(proof)=>{ensure!(ticket.plan.kind==OwnedRootKind::Trash&&ticket.plan.root_id==proof.root_id,"trash enrollment root differs");self.require_owned_trash_root(proof)?;}}
  let(raw,b3)=canonical(&ticket.plan)?;let(result,result_b3)=canonical(&root)?;
  ensure!(self.conn.execute("UPDATE remote_owned_capability_probe_activation SET phase=2,receipt=?6,receipt_b3=?7 WHERE scope=?1 AND owner=?2 AND probe=?3 AND plan=?4 AND plan_b3=?5 AND phase=1",params![hex(self.scope),hex(self.owner),hex(ticket.plan.probe),raw,b3,result,result_b3])?==1,"root enrollment completion CAS refused");
  let proof=*blake3::hash(&serde_json::to_vec(&("CS/owned-root-enrollment/v1",self.scope,self.owner,&ticket.plan,&root))?).as_bytes();
  Ok(RootEnrollmentOutcome{scope:self.scope,owner:self.owner,probe:ticket.plan.probe,plan:ticket.plan,root,proof})
 }
}

pub(crate) fn probe_consumed_for_root(conn:&Connection,scope:[u8;32],owner:[u8;32],probe:[u8;32])->Result<bool>{
 let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",[ACTIVATION_MODULE],|r|r.get(0))?;
 if !exists{return Ok(false)}
 Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_owned_capability_probe_activation WHERE scope=?1 AND owner=?2 AND probe=?3)",params![hex(scope),hex(owner),hex(probe)],|r|r.get(0))?)
}


impl HistoryJournal{
 pub(crate) fn require_current_ordinary_member(&self,current:&cloudsync_base::remote_history::CurrentFileVersion)->Result<crate::remote_history_logical_identity::LogicalIdentity>{
  use crate::remote_history_logical_identity::{require_ordinary_version,IdentityState};
  require_ordinary_version(&self.conn,self.scope,self.owner,current.logical_id,&current.relative,&current.object_id,&current.object_version,current.stored_bytes,IdentityState::Live)
 }
}


/// Exact resulting enabled owner policy tuple, never the pre-probe revision.
/// Authoritative only when atomically bound within the actual policy CAS.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActiveManagementPolicyStamp{
 pub control_generation:u64,pub policy_revision:u64,pub split_revision:u64,
 pub policy_digest:String,pub actual_config_owner_seal:[u8;32],pub readiness:[u8;32],
}
impl ActiveManagementPolicyStamp{
 fn validate(&self)->Result<()>{
  ensure!(self.control_generation>0&&self.policy_revision>0&&self.policy_digest.len()==64
   &&self.policy_digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
   &&self.actual_config_owner_seal!=[0;32]&&self.readiness!=[0;32],"active management policy stamp absent");Ok(())
 }
}
/// Persisted original owned-root proof is never detached/deleted when
/// history capture is switched off. Old active records omit this default
/// field, preserving their exact previously canonical serialization.
#[derive(Clone,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="mode",rename_all="snake_case",deny_unknown_fields)]
enum BoundRootDisposition{
 #[default] Active,
 RetainedHistory{disabled_from:ActiveManagementPolicyStamp,disabled_at:ActiveManagementPolicyStamp,confirmation:[u8;32]},
 /// Previously measured managed trash remains its own origin, not current
 /// send authority. Old active canonical rows are untouched.
 RetainedTrash{retained_from:ActiveManagementPolicyStamp,retained_at:ActiveManagementPolicyStamp,transition_receipt:[u8;32]},
}
impl BoundRootDisposition{
 fn is_active(&self)->bool{matches!(self,Self::Active)}
 fn validate(&self,root:&EnrolledManagementRoot,current:&ActiveManagementPolicyStamp)->Result<()>{
  if let Self::RetainedHistory{disabled_from,disabled_at,confirmation}=self{
   disabled_from.validate()?;disabled_at.validate()?;
   ensure!(matches!(root,EnrolledManagementRoot::History(_))&&*confirmation!=[0;32]&&disabled_from.control_generation.checked_add(1)==Some(disabled_at.control_generation)
    &&disabled_from.policy_revision==disabled_at.policy_revision&&disabled_from.split_revision==disabled_at.split_revision
    &&disabled_from.readiness==disabled_at.readiness&&disabled_from.policy_digest!=disabled_at.policy_digest&&disabled_from.actual_config_owner_seal!=disabled_at.actual_config_owner_seal
    &&current.control_generation>=disabled_at.control_generation&&(current.control_generation!=disabled_at.control_generation||current==disabled_at),
    "retained history root disable provenance invalid");
  }
  if let Self::RetainedTrash{retained_from,retained_at,transition_receipt}=self{
   retained_from.validate()?;retained_at.validate()?;
   ensure!(matches!(root,EnrolledManagementRoot::Trash(_))&&*transition_receipt!=[0;32]
    &&retained_from.control_generation.checked_add(1)==Some(retained_at.control_generation)
    &&retained_from.policy_revision==retained_at.policy_revision&&retained_from.split_revision==retained_at.split_revision
    &&retained_from.readiness==retained_at.readiness&&retained_from.policy_digest!=retained_at.policy_digest
    &&retained_from.actual_config_owner_seal!=retained_at.actual_config_owner_seal
    &&current.control_generation>=retained_at.control_generation&&(current.control_generation!=retained_at.control_generation||current==retained_at),
    "retained trash switch provenance invalid");
  }
  Ok(())
 }
}
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveRootBinding{scope:[u8;32],owner:[u8;32],root_enrollment_proof:[u8;32],probe:[u8;32],native_warning_confirmed:bool,stamp:ActiveManagementPolicyStamp,
 #[serde(default,skip_serializing_if="BoundRootDisposition::is_active")]
 disposition:BoundRootDisposition,
}
impl RootEnrollmentOutcome{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 /// Exact positive root readback from the same SQLite authority transaction;
 /// actual remote root/marker and current config still separately proved by
 /// the owner immediately before the intended CAS.
 pub(crate) fn require_current(&self,conn:&Connection)->Result<()>{
  require_probe_ledger_settled(conn,self.scope,self.owner)?;
  let(raw,b3)=canonical(&self.plan)?;let(root,root_b3)=canonical(&self.root)?;
  let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_owned_capability_probe_activation WHERE scope=?1 AND owner=?2 AND probe=?3 AND phase=2 AND plan=?4 AND plan_b3=?5 AND receipt=?6 AND receipt_b3=?7)",params![hex(self.scope),hex(self.owner),hex(self.probe),raw,b3,root,root_b3],|r|r.get(0))?;
  ensure!(exists,"actual root enrollment receipt changed");
  require_root_readback_in_state(conn,self.scope,self.owner,&self.root)?;
  Ok(())
 }
 /// Called within the actual owner policy CAS *only* after the product
 /// dispatcher admitted that exact scope/root/route; never an independent
 /// authority, never invokes policy writes or remote operations.
 pub(crate) fn bind_resulting_policy_in_tx(&self,tx:&rusqlite::Transaction<'_>,stamp:ActiveManagementPolicyStamp,native_warning_confirmed:bool)->Result<()>{
  let active:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM remote_owned_capability_probe_activation WHERE scope=?1 AND owner=?2 AND active IS NOT NULL)",params![hex(self.scope),hex(self.owner)],|r|r.get(0))?;
  ensure!(!active,"initial active binding requires no previous root");
  self.bind_policy_raw(tx,stamp,native_warning_confirmed)
 }
 fn bind_policy_raw(&self,tx:&rusqlite::Transaction<'_>,stamp:ActiveManagementPolicyStamp,native_warning_confirmed:bool)->Result<()>{
  stamp.validate()?;self.require_current(tx)?;
  let binding=ActiveRootBinding{scope:self.scope,owner:self.owner,root_enrollment_proof:self.proof,probe:self.probe,native_warning_confirmed,stamp,disposition:BoundRootDisposition::Active};
  let(raw,b3)=canonical(&binding)?;
  ensure!(tx.execute("UPDATE remote_owned_capability_probe_activation SET active=?4,active_b3=?5 WHERE scope=?1 AND owner=?2 AND probe=?3 AND phase=2 AND active IS NULL",params![hex(self.scope),hex(self.owner),hex(self.probe),raw,b3])?==1,"root activation policy binding already used");Ok(())
 }
}
fn require_root_readback_in_state(conn:&Connection,scope:[u8;32],owner:[u8;32],root:&EnrolledManagementRoot)->Result<()>{
 match root{
  EnrolledManagementRoot::History(proof)=>{proof.validate()?;let(raw,b3)=canonical(proof)?;
   let ok:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_history_root WHERE scope=?1 AND owner=?2 AND phase=2 AND proof=?3 AND proof_b3=?4)",params![hex(scope),hex(owner),raw,b3],|r|r.get(0))?;ensure!(ok,"durable actual history root changed");}
  EnrolledManagementRoot::Trash(proof)=>{let(raw,b3)=canonical(proof)?;
   let ok:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM remote_recycle_root WHERE scope=?1 AND owner=?2 AND phase=2 AND proof=?3 AND proof_b3=?4)",params![hex(scope),hex(owner),raw,b3],|r|r.get(0))?;ensure!(ok,"durable actual trash root changed");}
 }
 Ok(())
}
/// Exact active bindings for a single owner. There may be one history and
/// one owned-trash root, never duplicates, and all must carry one current
/// policy stamp. A root enrollment without a successful CAS is not active.
fn bound_root_records(conn:&Connection,scope:[u8;32],owner:[u8;32],stamp:&ActiveManagementPolicyStamp)->Result<Vec<(ActiveRootBinding,EnrolledManagementRoot)>>{
 stamp.validate()?;require_probe_ledger_settled(conn,scope,owner)?;require_root_activation_settled(conn,scope,owner)?;
 let mut stmt=conn.prepare("SELECT active,active_b3,plan,plan_b3,receipt,receipt_b3 FROM remote_owned_capability_probe_activation WHERE scope=?1 AND owner=?2 AND phase=2 AND active IS NOT NULL")?;
 let mut rows=stmt.query(params![hex(scope),hex(owner)])?;let mut result=Vec::new();let mut kinds=std::collections::BTreeSet::new();
 while let Some(row)=rows.next()?{
  let active:ActiveRootBinding=decode(&row.get::<_,Vec<u8>>(0)?,&row.get::<_,String>(1)?)?;
  let plan:RootEnrollmentPlan=decode(&row.get::<_,Vec<u8>>(2)?,&row.get::<_,String>(3)?)?;
  let root:EnrolledManagementRoot=decode(&row.get::<_,Vec<u8>>(4)?,&row.get::<_,String>(5)?)?;
  let(kind,root_id)=match &root{EnrolledManagementRoot::History(r)=>(OwnedRootKind::History,&r.root_id),EnrolledManagementRoot::Trash(r)=>(OwnedRootKind::Trash,&r.root_id)};
  ensure!(kinds.insert(match kind{OwnedRootKind::History=>1,OwnedRootKind::Trash=>2})&&plan.kind==kind&&plan.root_id==*root_id&&active.scope==scope&&active.owner==owner&&active.probe==plan.probe&&&active.stamp==stamp,"active root policy/owner/kind changed or ambiguous");
  let proof=*blake3::hash(&serde_json::to_vec(&("CS/owned-root-enrollment/v1",scope,owner,&plan,&root))?).as_bytes();
  ensure!(proof==active.root_enrollment_proof,"active root enrollment proof differs");
  require_root_readback_in_state(conn,scope,owner,&root)?;
  active.disposition.validate(&root,&active.stamp)?;
  if let BoundRootDisposition::RetainedTrash{retained_from,retained_at,transition_receipt}=&active.disposition{
   let receipt=recycle_switch::load_exact_receipt(conn,scope,owner,retained_at.control_generation,*transition_receipt)?;
   ensure!(receipt.old()==retained_from&&receipt.new()==retained_at
    &&receipt.old_selected()==cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash
    &&receipt.target()!=cloudsync_base::remote_recycle_transition::RecycleRouteTarget::Managed,"retained trash durable transition origin differs");
  }
  result.push((active,root));
 }
 Ok(result)
}
fn active_root_bindings(conn:&Connection,scope:[u8;32],owner:[u8;32],stamp:&ActiveManagementPolicyStamp)->Result<Vec<(ActiveRootBinding,EnrolledManagementRoot)>>{
 let mut active=bound_root_records(conn,scope,owner,stamp)?;
 ensure!(!active.iter().any(|(b,_)|matches!(b.disposition,BoundRootDisposition::RetainedTrash{..})),
  "retained trash requires independent future ordinary lifecycle; active admission HOLD");
 active.retain(|(b,_)|b.disposition.is_active());
 ensure!(!active.is_empty(),"no actual active owned management root (retained history is not active)");Ok(active)
}
/// State-bound retained proof only. The Local adapter must independently
/// verify actual native marker/root and reconstruct its original measured
/// permanent-delete capability. Never hand out the active move token.
pub(crate) struct RetainedHistoryBinding{
 scope:[u8;32],owner:[u8;32],root:ScopeProof,probe:[u8;32],stamp:ActiveManagementPolicyStamp,native_warning_confirmed:bool,
}
impl RetainedHistoryBinding{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn root(&self)->&ScopeProof{&self.root}
 pub(crate) fn probe(&self)->[u8;32]{self.probe}
 pub(crate) fn stamp(&self)->&ActiveManagementPolicyStamp{&self.stamp}
 pub(crate) fn native_warning_confirmed(&self)->bool{self.native_warning_confirmed}
}
pub(crate) fn require_retained_history_binding(conn:&Connection,scope:[u8;32],owner:[u8;32],stamp:&ActiveManagementPolicyStamp)->Result<Option<RetainedHistoryBinding>>{
 crate::workspace_policy_state::require_retained_history_policy(conn,stamp)?;
 let mut found=None;
 for(binding,root)in bound_root_records(conn,scope,owner,stamp)?{
  if matches!(binding.disposition,BoundRootDisposition::RetainedTrash{..}){continue}
  if !binding.disposition.is_active(){
   let EnrolledManagementRoot::History(root)=root else{anyhow::bail!("non-history root marked retained")};
   ensure!(found.is_none(),"multiple retained history roots");
   found=Some(RetainedHistoryBinding{scope,owner,root,probe:binding.probe,stamp:binding.stamp,native_warning_confirmed:binding.native_warning_confirmed});
  }else{
   ensure!(!matches!(root,EnrolledManagementRoot::History(_)),"history OFF with still-active history binding; HOLD");
  }
 }
 Ok(found)
}
/// State-bound retained trash proof only. Its actual adapter must reobserve
/// original root and original measured capability, and expose only
/// independent browse/restore/permanent-delete/empty for this origin.
pub(crate) struct RetainedTrashBinding{scope:[u8;32],owner:[u8;32],root:TrashRootProof,probe:[u8;32],stamp:ActiveManagementPolicyStamp,transition:[u8;32]}
impl RetainedTrashBinding{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn root(&self)->&TrashRootProof{&self.root}
 pub(crate) fn probe(&self)->[u8;32]{self.probe}
 pub(crate) fn stamp(&self)->&ActiveManagementPolicyStamp{&self.stamp}
 pub(crate) fn transition(&self)->[u8;32]{self.transition}
}
pub(crate) fn require_retained_trash_binding(conn:&Connection,scope:[u8;32],owner:[u8;32],stamp:&ActiveManagementPolicyStamp)->Result<Option<RetainedTrashBinding>>{
 let policy=crate::workspace_policy_state::require_recycle_switch_policy_stamp(conn,stamp)?;
 let mut result=None;
 for(binding,root)in bound_root_records(conn,scope,owner,stamp)?{
  if let BoundRootDisposition::RetainedTrash{transition_receipt,..}=binding.disposition{
   let EnrolledManagementRoot::Trash(root)=root else{anyhow::bail!("retained trash root kind differs")};
   ensure!(result.is_none()&&!(policy.policy.recycle_enabled()==Some(true)&&policy.policy.recycle_strategy()==cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash),"retained trash still selected for active send");
   result=Some(RetainedTrashBinding{scope,owner,root,probe:binding.probe,stamp:binding.stamp,transition:transition_receipt});
  }
 }
 Ok(result)
}
/// Existing actual root-set adapter for the switch commit. The original
/// native readiness object retains its actual root/marker/parent leases
/// through the same policy/receipt/root transaction. Other providers must
/// supply their independently qualified owner adapter; no constructor from
/// arbitrary scope IDs or advertisements.
#[cfg(windows)]
pub(crate) struct VerifiedRecycleSwitchRoots<'a>{ready:&'a crate::remote_history_transport::local::DirectLocalProbeReadiness}
#[cfg(windows)]
impl<'a> VerifiedRecycleSwitchRoots<'a>{
 pub(crate) fn from_local_ready(ready:&'a crate::remote_history_transport::local::DirectLocalProbeReadiness,
  old:&ActiveManagementPolicyStamp,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(ready.scope()==scope&&ready.owner()==owner&&ready.binding_proof()==old.readiness,"actual recycle switch root readiness differs");Ok(Self{ready})
 }
}
#[cfg(windows)]
fn restamp_recycle_switch_roots_in_tx(tx:&rusqlite::Transaction<'_>,receipt:&recycle_switch::RecycleSwitchReceipt,
 roots:&VerifiedRecycleSwitchRoots<'_>)->Result<()>{
 use cloudsync_base::remote_recycle::RecycleStrategy;
 use cloudsync_base::remote_recycle_transition::RecycleRouteTarget;
 let scope=receipt.scope();let owner=receipt.owner();let old=receipt.old();let new=receipt.new();let ready=roots.ready;
 ensure!(ready.scope()==scope&&ready.owner()==owner&&ready.binding_proof()==old.readiness&&ready.binding_proof()==new.readiness,"actual existing root set changed at switch commit");
 // This first authority transition only retains previously active Managed
 // trash while recording explicit DisabledManaged metadata. No target
 // activation, native-provider operation or future permanent group grant.
 ensure!(receipt.target()==RecycleRouteTarget::DisabledManaged,"new selected route activation not qualified");
 let records=bound_root_records(tx,scope,owner,old)?;
 let mut has_history=false;let mut has_trash=false;let mut active_trash=false;
 for(binding,root)in &records{
  match root{
   EnrolledManagementRoot::History(h)=>{ensure!(ready.roots().history()==Some(h)&&!has_history,"actual switch history root differs");has_history=true;},
   EnrolledManagementRoot::Trash(t)=>{ensure!(ready.roots().trash()==Some(t)&&!has_trash,"actual switch trash root differs");has_trash=true;active_trash=binding.disposition.is_active();}
  }
 }
 ensure!(has_history==ready.roots().history().is_some()&&has_trash==ready.roots().trash().is_some(),"actual unmanaged root evidence; recycle switch held");
 ensure!(has_trash&&active_trash&&receipt.old_selected()==RecycleStrategy::MoveToOwnedTrash,"old actual active managed send disposition differs");
 let proof=receipt.proof()?;
 for(mut binding,root)in records{
  let(raw,b3)=canonical(&binding)?;
  if matches!(root,EnrolledManagementRoot::Trash(_)){
   if binding.disposition.is_active(){
    binding.disposition=BoundRootDisposition::RetainedTrash{retained_from:old.clone(),retained_at:new.clone(),transition_receipt:proof};
   }
  }
  binding.stamp=new.clone();let(next,next_b3)=canonical(&binding)?;
  ensure!(tx.execute("UPDATE remote_owned_capability_probe_activation SET active=?6,active_b3=?7 WHERE scope=?1 AND owner=?2 AND probe=?3 AND phase=2 AND active=?4 AND active_b3=?5",
   params![hex(scope),hex(owner),hex(binding.probe),raw,b3,next,next_b3])?==1,"recycle switch existing-root CAS refused");
 }
 let result=bound_root_records(tx,scope,owner,new)?;
 ensure!(result.len()==usize::from(has_history)+usize::from(has_trash),"recycle switch existing root set lost");
 for(binding,root)in result{
  match root{
   EnrolledManagementRoot::History(h)=>ensure!(ready.roots().history()==Some(&h),"recycle switch altered history root"),
   EnrolledManagementRoot::Trash(t)=>ensure!(ready.roots().trash()==Some(&t)&&!binding.disposition.is_active(),"recycle switch trash disposition readback differs"),
  }
 }
 Ok(())
}
pub(crate) fn require_active_management_bindings(conn:&Connection,scope:[u8;32],owner:[u8;32],stamp:&ActiveManagementPolicyStamp)->Result<Vec<([u8;32],EnrolledManagementRoot,bool)>>{
 Ok(active_root_bindings(conn,scope,owner,stamp)?.into_iter().map(|(b,r)|(b.probe,r,b.native_warning_confirmed)).collect())
}
pub(crate) fn require_active_management_binding(conn:&Connection,scope:[u8;32],owner:[u8;32],stamp:&ActiveManagementPolicyStamp)->Result<([u8;32],EnrolledManagementRoot,bool)>{
 let mut roots=require_active_management_bindings(conn,scope,owner,stamp)?;
 ensure!(roots.len()==1,"single active management route requested for combined policy");
 Ok(roots.pop().unwrap())
}
impl RootEnrollmentOutcome{
 /// Explicit second-root activation only. Actual owner must have loaded the
 /// old native active route BEFORE enrolling the new root, then re-observed
 /// both roots in the resulting policy stamp. Both stamps change atomically
 /// with the policy CAS, never a separate update to existing active state.
 #[cfg(windows)]
 pub(crate) fn bind_additional_policy_in_tx(&self,tx:&rusqlite::Transaction<'_>,prior:&crate::remote_history_transport::local::probe::VerifiedActiveManagementRoute,
  old:&ActiveManagementPolicyStamp,new:ActiveManagementPolicyStamp,native_warning_confirmed:bool)->Result<()>{
  new.validate()?;self.require_current(tx)?;
  ensure!(old.control_generation.checked_add(1)==Some(new.control_generation)&&old.policy_revision==new.policy_revision&&old.split_revision==new.split_revision
   &&prior.scope()==self.scope&&prior.owner()==self.owner&&prior.stamp()==old,"additional management resulting policy or prior owner mismatch");
  let mut roots=bound_root_records(tx,self.scope,self.owner,old)?;
  ensure!(roots.len()==1&&roots[0].0.disposition.is_active(),"additional management activation requires one active prior root; retained root needs a separate full-set transition");
  let(mut binding,root)=roots.pop().unwrap();
  ensure!(&root==prior.root()&&binding.probe==prior.probe_proof()&&match (&root,&self.root){
   (EnrolledManagementRoot::History(h),EnrolledManagementRoot::Trash(t))|(EnrolledManagementRoot::Trash(t),EnrolledManagementRoot::History(h))=>h.root_id==t.root_id&&h.history_folder_id!=t.trash_folder_id,
   _=>false},"additional management root differs or duplicate");
  let(old_raw,old_b3)=canonical(&binding)?;binding.stamp=new.clone();let(raw,b3)=canonical(&binding)?;
  ensure!(tx.execute("UPDATE remote_owned_capability_probe_activation SET active=?6,active_b3=?7 WHERE scope=?1 AND owner=?2 AND probe=?3 AND phase=2 AND active=?4 AND active_b3=?5",
   params![hex(self.scope),hex(self.owner),hex(binding.probe),old_raw,old_b3,raw,b3])?==1,"previous active management CAS refused");
  self.bind_policy_raw(tx,new,native_warning_confirmed)?;
  Ok(())
 }
}
/// Exact same-root metadata-only policy restamp. All independently verified
/// active roots are required and their original proof/warning/owner/receipt
/// remain unchanged. No native mutation, root enrollment or capability mint.
#[cfg(windows)]
pub(crate) fn restamp_active_management_policy_in_tx(tx:&rusqlite::Transaction<'_>,
 routes:&[crate::remote_history_transport::local::probe::VerifiedActiveManagementRoute],
 old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp)->Result<()>{
 old.validate()?;new.validate()?;
 ensure!((1..=2).contains(&routes.len())&&old.control_generation.checked_add(1)==Some(new.control_generation)
  &&old.policy_revision==new.policy_revision&&old.split_revision==new.split_revision
  &&old.readiness==new.readiness&&old.policy_digest!=new.policy_digest
  &&old.actual_config_owner_seal!=new.actual_config_owner_seal,"same-root resulting policy stamp differs");
 let scope=routes[0].scope();let owner=routes[0].owner();
 ensure!(routes.iter().all(|r|r.scope()==scope&&r.owner()==owner&&r.stamp()==old),"active route token owner/old stamp differs");
 crate::remote_delete_delay::require_remote_management_policy_transition_settled(tx,scope,owner,false)?;
 let bindings=bound_root_records(tx,scope,owner,old)?;
 ensure!(bindings.len()==routes.len()&&bindings.iter().all(|(b,_)|b.disposition.is_active()),"incomplete actual active root set or retained history requires separate full-set restamp");
 for(mut binding,root)in bindings{
  let mut matches=routes.iter().filter(|r|r.probe_proof()==binding.probe&&r.root()==&root&&r.native_warning_confirmed()==binding.native_warning_confirmed);
  ensure!(matches.next().is_some()&&matches.next().is_none(),"same-root active route token differs or duplicate");
  let(old_raw,old_b3)=canonical(&binding)?;
  binding.stamp=new.clone();let(raw,b3)=canonical(&binding)?;
  ensure!(tx.execute("UPDATE remote_owned_capability_probe_activation SET active=?6,active_b3=?7 WHERE scope=?1 AND owner=?2 AND probe=?3 AND phase=2 AND active=?4 AND active_b3=?5",
   params![hex(scope),hex(owner),hex(binding.probe),old_raw,old_b3,raw,b3])?==1,"active management same-root CAS refused");
 }
 let after=active_root_bindings(tx,scope,owner,new)?;
 ensure!(after.len()==routes.len()&&after.iter().all(|(b,root)|routes.iter().any(|r|r.probe_proof()==b.probe&&r.root()==root&&r.native_warning_confirmed()==b.native_warning_confirmed)),"same-root resulting readback differs");
 Ok(())
}

/// Only the real owner policy CAS calls this AFTER writing its exact new
/// history-OFF row in the SAME SQLite transaction. No remote I/O, deletion,
/// root adoption, capability mint, or disabling vendor-native versions.
#[cfg(windows)]
pub(crate) fn retain_history_root_in_tx(tx:&rusqlite::Transaction<'_>,
 routes:&[crate::remote_history_transport::local::probe::VerifiedActiveManagementRoute],
 old:&ActiveManagementPolicyStamp,new:&ActiveManagementPolicyStamp,confirmation:[u8;32])->Result<()>{
 old.validate()?;new.validate()?;
 ensure!((1..=2).contains(&routes.len())&&confirmation!=[0;32]&&old.control_generation.checked_add(1)==Some(new.control_generation)
  &&old.policy_revision==new.policy_revision&&old.split_revision==new.split_revision&&old.readiness==new.readiness
  &&old.policy_digest!=new.policy_digest&&old.actual_config_owner_seal!=new.actual_config_owner_seal,"retained history resulting policy stamp differs");
 let scope=routes[0].scope();let owner=routes[0].owner();
 ensure!(routes.iter().all(|r|r.scope()==scope&&r.owner()==owner&&r.stamp()==old),"retained history actual old root tokens differ");
 crate::remote_delete_delay::require_remote_management_policy_transition_settled(tx,scope,owner,false)?;
 crate::workspace_policy_state::require_retained_history_policy(tx,new)?;
 let bindings=bound_root_records(tx,scope,owner,old)?;
 ensure!(bindings.len()==routes.len()&&bindings.iter().all(|(b,_)|b.disposition.is_active()),"retained history requires complete original active set");
 let mut retained=0;
 for(mut binding,root)in bindings{
  let mut matched=routes.iter().filter(|r|r.probe_proof()==binding.probe&&r.root()==&root&&r.native_warning_confirmed()==binding.native_warning_confirmed);
  ensure!(matched.next().is_some()&&matched.next().is_none(),"retained history actual original route missing or duplicate");
  let(raw,b3)=canonical(&binding)?;
  if matches!(root,EnrolledManagementRoot::History(_)){
   retained+=1;binding.disposition=BoundRootDisposition::RetainedHistory{disabled_from:old.clone(),disabled_at:new.clone(),confirmation};
  }
  binding.stamp=new.clone();
  let(after,after_b3)=canonical(&binding)?;
  ensure!(tx.execute("UPDATE remote_owned_capability_probe_activation SET active=?6,active_b3=?7 WHERE scope=?1 AND owner=?2 AND probe=?3 AND phase=2 AND active=?4 AND active_b3=?5",params![hex(scope),hex(owner),hex(binding.probe),raw,b3,after,after_b3])?==1,"retained history same-root CAS refused");
 }
 ensure!(retained==1,"retained history requires one actual old history root");
 let after=bound_root_records(tx,scope,owner,new)?;
 ensure!(after.len()==routes.len()&&after.iter().filter(|(b,_)|!b.disposition.is_active()).count()==1
  &&after.iter().all(|(b,r)|routes.iter().any(|t|t.probe_proof()==b.probe&&t.root()==r&&t.native_warning_confirmed()==b.native_warning_confirmed)),"retained history actual resulting full root set differs");
 Ok(())
}

/// Deny-only fence for the older state bundle setter. It cannot restamp
/// retained provenance to a new owner/config policy, so any actual retained
/// root forces the explicit same-root owner path instead. No healthy sync
/// read calls this function.
pub(crate) fn require_no_retained_history_policy_writer(conn:&Connection)->Result<()>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[ACTIVATION_MODULE],|r|r.get(0)).optional()?;
 let ddl:Option<String>=conn.query_row("SELECT sql FROM sqlite_master WHERE type='table' AND name=?1",[ACTIVATION_MODULE],|r|r.get(0)).optional()?;
 if version.is_none(){ensure!(ddl.is_none(),"retained history enrollment orphan");return Ok(())}
 ensure!(version==Some(1)&&ddl.as_deref()==Some(ACTIVATION_SQL),"retained history enrollment schema unknown");
 let mut stmt=conn.prepare("SELECT CASE WHEN length(active)<=131072 THEN active END,active_b3,phase FROM remote_owned_capability_probe_activation WHERE active IS NOT NULL")?;
 let mut rows=stmt.query([])?;
 while let Some(r)=rows.next()?{
  let binding:ActiveRootBinding=decode(&r.get::<_,Vec<u8>>(0)?,&r.get::<_,String>(1)?)?;
  ensure!(r.get::<_,i64>(2)?==2&&binding.disposition.is_active(),"retained history root requires exact same-owner policy restamp; HOLD");
 }
 Ok(())
}
/// Inactive ordinary owner: a qualification-only synthetic probe is not a
/// request to alter normal files. Owned-root enrollment/group/delay/history
/// evidence, however, cannot be bypassed by a disabled/missing policy.
pub(crate) fn require_no_managed_data_plane_evidence(conn:&Connection)->Result<()>{
 let module:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module GLOB 'remote_history*' OR module GLOB 'remote_recycle*' OR module GLOB 'remote_delete_delay*' OR module GLOB 'remote_owned_capability_probe_activation*')",[],|r|r.get(0))?;
 let orphan:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name GLOB 'remote_history*' OR name GLOB 'remote_recycle*' OR name GLOB 'remote_delete_delay*' OR name GLOB 'remote_owned_capability_probe_activation*')",[],|r|r.get(0))?;
 ensure!(!module&&!orphan,"retained management data-plane state cannot use legacy mutation");Ok(())
}

#[cfg(test)]
mod retained_history_binding_wire_tests{
 use super::*;
 #[derive(Serialize)]
 struct LegacyActiveRootBinding{scope:[u8;32],owner:[u8;32],root_enrollment_proof:[u8;32],probe:[u8;32],native_warning_confirmed:bool,stamp:ActiveManagementPolicyStamp}
 #[test]fn retained_disposition_preserves_original_canonical_active_and_off_stamp_provenance()->Result<()>{
  let old=ActiveManagementPolicyStamp{control_generation:3,policy_revision:1,split_revision:0,policy_digest:hex([1;32]),actual_config_owner_seal:[2;32],readiness:[3;32]};
  let legacy=LegacyActiveRootBinding{scope:[4;32],owner:[5;32],root_enrollment_proof:[6;32],probe:[7;32],native_warning_confirmed:true,stamp:old.clone()};
  let(raw,b3)=canonical(&legacy)?;
  let mut bound:ActiveRootBinding=decode(&raw,&b3)?;
  assert!(bound.disposition.is_active());assert_eq!(canonical(&bound)?,(raw,b3));
  let mut next=old.clone();next.control_generation+=1;next.policy_digest=hex([8;32]);next.actual_config_owner_seal=[9;32];
  let root=EnrolledManagementRoot::History(ScopeProof{root_id:"root".into(),history_folder_id:"history".into(),marker_id:"marker".into(),marker_version:"version".into(),marker_b3:[10;32]});
  bound.stamp=next.clone();bound.disposition=BoundRootDisposition::RetainedHistory{disabled_from:old.clone(),disabled_at:next.clone(),confirmation:[11;32]};
  bound.disposition.validate(&root,&next)?;
  assert!(!bound.disposition.is_active());
  let(raw,b3)=canonical(&bound)?;let round:ActiveRootBinding=decode(&raw,&b3)?;
  assert!(!round.disposition.is_active());assert_eq!(round.root_enrollment_proof,[6;32]);assert_eq!(round.probe,[7;32]);assert!(round.native_warning_confirmed);
  let mut wrong=next.clone();wrong.actual_config_owner_seal=[12;32];
  assert!(round.disposition.validate(&root,&wrong).is_err());
  assert!(round.disposition.validate(&root,&old).is_err());
  let bad=BoundRootDisposition::RetainedHistory{disabled_from:old,disabled_at:next.clone(),confirmation:[0;32]};
  assert!(bad.validate(&root,&next).is_err());Ok(())
 }
}
