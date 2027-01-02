//! Shared external configuration edit receipt. Metadata only: never put raw
//! configuration bytes, credentials, paths or secret references in SQLite/WAL.
//! An editor must qualify its current owner and native file before reserving.
//! This is a pending/receipt journal, not an alternate config authority.
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior,params};
use serde::{Deserialize,Serialize};

const MODULE:&str="external_config_edit";
const VERSION:i64=1;
const CAP:i64=64*1024;
pub(crate) const CONFIG_CAP:u64=1024*1024;
const DDL:&str="
 CREATE TABLE external_config_edit_pending(id INTEGER PRIMARY KEY CHECK(id=1),
    payload BLOB NOT NULL, digest TEXT NOT NULL);
 CREATE TABLE external_config_edit_receipt(operation TEXT PRIMARY KEY,
    payload BLOB NOT NULL, digest TEXT NOT NULL) WITHOUT ROWID;";
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileSeal{
    pub(crate) native_id:String,
    pub(crate) bytes:u64,
    pub(crate) b3:String,
    pub(crate) acl:String,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reservation{
    pub(crate) operation:String,
    pub(crate) owner_digest:String,
    pub(crate) path_digest:String,
    pub(crate) parent_native:String,
    pub(crate) parent_acl:String,
    pub(crate) old:FileSeal,
    pub(crate) new_len:u64,
    pub(crate) new_b3:String,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prepared{
    pub(crate) expected:Reservation,
    pub(crate) next:FileSeal,
}
/// Metadata-only intent for the exact existing split compatibility policy
/// projection. No serialized storage/route config, key, or user payload.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChecksumProjectionTransition{
    pub(crate) old_digest:String,pub(crate) new_digest:String,
    pub(crate) old_generation:u64,pub(crate) old_split_revision:u64,
    pub(crate) requested:crate::large_file_chunk_policy::ExternalHashCompatibility,
}
// First publication has independently qualified absence, not a fabricated
// old file seal. Only metadata digests are kept in the same pending journal.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreshRouteReservation{
    pub(crate) operation:String,
    pub(crate) owner_digest:String,
    pub(crate) path_digest:String,
    pub(crate) parent_native:String,
    pub(crate) parent_acl:String,
    pub(crate) absence_digest:String,
    pub(crate) new_len:u64,
    pub(crate) new_b3:String,
    pub(crate) old_bundle:String,
    pub(crate) new_bundle:String,
    pub(crate) old_generation:u64,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreshRoutePrepared{
    pub(crate) expected:FreshRouteReservation,
    pub(crate) next:FileSeal,
}
fn check_fresh_route(r:&FreshRouteReservation)->Result<()>{
    ensure!(lower_hex(&r.operation,32)&&native(&r.parent_native)
        &&[&r.owner_digest,&r.path_digest,&r.parent_acl,&r.absence_digest,&r.new_b3,&r.old_bundle,&r.new_bundle].iter().all(|v|lower_hex(v,64))
        &&r.new_len>0&&r.new_len<=CONFIG_CAP&&r.old_generation>0&&r.old_bundle!=r.new_bundle,
        "invalid fresh route publication evidence");
    Ok(())
}
fn check_fresh_prepared(p:&FreshRoutePrepared)->Result<()>{
    check_fresh_route(&p.expected)?;
    ensure!(seal(&p.next)&&p.next.bytes==p.expected.new_len&&p.next.b3==p.expected.new_b3
        &&p.next.native_id!=p.expected.parent_native,"invalid fresh route stage proof");
    Ok(())
}
/// Initial route creation, never replacement. This is evidence for the same
/// common pending/receipt authority, not a second config or route database.
/// Route and canonical catalog bytes remain in their owned files, never WAL.
#[cfg(windows)]
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InitialRoutePolicyTransition{
    pub(crate) original_digest:String,
    pub(crate) old_digest:String,pub(crate) new_digest:String,
    pub(crate) old_revisions:(u64,u64,u64),pub(crate) new_revisions:(u64,u64,u64),
}
#[cfg(windows)]
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InitialRouteReservation{
    pub(crate) operation:String,pub(crate) owner_digest:String,
    pub(crate) path_digest:String,pub(crate) catalog_path_digest:String,
    pub(crate) parent_native:String,pub(crate) parent_acl:String,
    pub(crate) new_len:u64,pub(crate) new_b3:String,
    pub(crate) catalog_len:u64,pub(crate) catalog_b3:String,
    pub(crate) policy:InitialRoutePolicyTransition,
}
#[cfg(windows)]
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InitialRoutePrepared{
    pub(crate) expected:InitialRouteReservation,pub(crate) next:FileSeal,
    pub(crate) catalog_parent_native:String,pub(crate) catalog_parent_acl:String,
    pub(crate) catalog:FileSeal,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="phase",rename_all="snake_case",deny_unknown_fields)]
enum Pending{
    FreshRouteReserved{value:FreshRouteReservation},
    FreshRoutePrepared{value:FreshRoutePrepared},
    FreshCatalogArmed{value:FreshRoutePrepared},
    FreshCatalogReady{value:FreshRoutePrepared,catalog_native:String,catalog_acl:String,initial_catalog:FileSeal},
    Reserved{value:Reservation,#[serde(default,skip_serializing_if="Option::is_none")] checksum:Option<ChecksumProjectionTransition>},
    Prepared{value:Prepared,#[serde(default,skip_serializing_if="Option::is_none")] checksum:Option<ChecksumProjectionTransition>},
    #[cfg(windows)] InitialRouteReserved{value:InitialRouteReservation},
    #[cfg(windows)] InitialRoutePrepared{value:InitialRoutePrepared},
}
fn lower_hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|x|x.is_ascii_digit()||(b'a'..=b'f').contains(&x))}
fn native(s:&str)->bool{s.split_once(':').is_some_and(|(vol,id)|lower_hex(vol,16)&&lower_hex(id,32)&&vol!="0000000000000000"&&id!="00000000000000000000000000000000")}
fn seal(s:&FileSeal)->bool{native(&s.native_id)&&s.bytes>0&&s.bytes<=CONFIG_CAP&&lower_hex(&s.b3,64)&&lower_hex(&s.acl,64)}
fn check_reservation(v:&Reservation)->Result<()>{
    ensure!(lower_hex(&v.operation,32)&&lower_hex(&v.owner_digest,64)&&lower_hex(&v.path_digest,64)
        &&native(&v.parent_native)&&lower_hex(&v.parent_acl,64)&&seal(&v.old)
        &&v.new_len>0&&v.new_len<=CONFIG_CAP&&lower_hex(&v.new_b3,64)&&v.new_b3!=v.old.b3,
        "invalid external configuration edit evidence");
    Ok(())
}
fn check_prepared(v:&Prepared)->Result<()>{
    check_reservation(&v.expected)?;
    ensure!(seal(&v.next)&&v.next.native_id!=v.expected.old.native_id&&v.next.acl==v.expected.old.acl
        &&v.next.bytes==v.expected.new_len&&v.next.b3==v.expected.new_b3,
        "external configuration stage does not match reserved bytes or security");
    Ok(())
}
#[cfg(windows)]
fn check_initial_route_reservation(v:&InitialRouteReservation)->Result<()>{
    let p=&v.policy;let old=p.old_revisions;let next=p.new_revisions;
    let nonzero=|s:&str|lower_hex(s,64)&&s.bytes().any(|b|b!=b'0');
    ensure!(lower_hex(&v.operation,32)&&nonzero(&v.owner_digest)&&nonzero(&v.path_digest)&&nonzero(&v.catalog_path_digest)
        &&v.path_digest!=v.catalog_path_digest&&native(&v.parent_native)&&nonzero(&v.parent_acl)
        &&v.new_len>0&&v.new_len<=CONFIG_CAP&&nonzero(&v.new_b3)
        &&v.catalog_len>0&&v.catalog_len<=CONFIG_CAP&&nonzero(&v.catalog_b3)
        &&nonzero(&p.original_digest)&&nonzero(&p.old_digest)&&nonzero(&p.new_digest)&&p.old_digest!=p.new_digest
        &&(old==(0,0,0)||old.0>0&&old.1>0)&&old.0.checked_add(1)==Some(next.0)
        &&next.1>0&&next.2>0&&next.1>=old.1&&next.2>=old.2,
        "invalid exact initial Direct route create evidence");Ok(())
}
#[cfg(windows)]
fn check_initial_route_prepared(v:&InitialRoutePrepared)->Result<()>{
    check_initial_route_reservation(&v.expected)?;
    ensure!(seal(&v.next)&&seal(&v.catalog)&&native(&v.catalog_parent_native)&&lower_hex(&v.catalog_parent_acl,64)
        &&v.next.native_id!=v.catalog.native_id&&v.next.native_id!=v.expected.parent_native
        &&v.catalog.native_id!=v.catalog_parent_native&&v.catalog_parent_native!=v.expected.parent_native
        &&v.catalog_parent_native!=v.next.native_id&&v.catalog.native_id!=v.expected.parent_native
        &&v.next.native_id[..16]==v.expected.parent_native[..16]
        &&v.catalog.native_id[..16]==v.expected.parent_native[..16]&&v.catalog_parent_native[..16]==v.expected.parent_native[..16]
        &&v.catalog_parent_acl.bytes().any(|b|b!=b'0')
        &&v.next.bytes==v.expected.new_len&&v.next.b3==v.expected.new_b3
        &&v.catalog.bytes==v.expected.catalog_len&&v.catalog.b3==v.expected.catalog_b3,
        "initial route/catalog native stage does not match reserved evidence");Ok(())
}
fn validate(v:&Pending)->Result<()>{
    let checksum=match v{
        Pending::FreshRouteReserved{value}=>return check_fresh_route(value),
        Pending::FreshRoutePrepared{value}|Pending::FreshCatalogArmed{value}=>return check_fresh_prepared(value),
        Pending::FreshCatalogReady{value,catalog_native,catalog_acl,initial_catalog}=>{
            check_fresh_prepared(value)?;
            ensure!(native(catalog_native)&&lower_hex(catalog_acl,64)&&catalog_native!=&value.expected.parent_native
                &&catalog_native!=&value.next.native_id&&seal(initial_catalog)&&&initial_catalog.native_id!=catalog_native
                &&initial_catalog.native_id!=value.next.native_id,"invalid fresh catalog root receipt");
            return Ok(())
        }
        Pending::Reserved{value,checksum}=>{check_reservation(value)?;checksum},
        Pending::Prepared{value,checksum}=>{check_prepared(value)?;checksum},
        #[cfg(windows)] Pending::InitialRouteReserved{value}=>return check_initial_route_reservation(value),
        #[cfg(windows)] Pending::InitialRoutePrepared{value}=>return check_initial_route_prepared(value),
    };
    if let Some(c)=checksum{ensure!(lower_hex(&c.old_digest,64)&&lower_hex(&c.new_digest,64)&&c.old_digest!=c.new_digest&&c.old_generation>0&&c.old_split_revision>0,"invalid checksum projection transition evidence");}
    Ok(())
}
fn encode(v:&Pending)->Result<(Vec<u8>,String)>{
    validate(v)?;let raw=serde_json::to_vec(v)?;
    ensure!(raw.len() as i64<=CAP,"external config receipt metadata exceeds bound");
    let digest=blake3::hash(&raw).to_hex().to_string();Ok((raw,digest))
}
fn schema(conn:&Connection)->Result<bool>{
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    let tables:i64=conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('external_config_edit_pending','external_config_edit_receipt')",[],|r|r.get(0))?;
    ensure!(match version{None=>tables==0,Some(v)=>v==VERSION&&tables==2},"unknown external configuration journal schema; retained");
    Ok(version.is_some())
}
/// Noncreating reader fence in the same state authority snapshot. When the
/// module is absent, require no orphan tables; any pending phase means HOLD,
/// including a crash before the stage file was fully qualified.
pub(crate) fn require_settled(conn:&Connection)->Result<()>{
    if schema(conn)?{
        ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM external_config_edit_pending)",[],|r|r.get::<_,bool>(0))?,
            "external configuration edit pending; exact recovery required");
    }
    Ok(())
}
fn read_pending(conn:&Connection)->Result<Pending>{
    ensure!(schema(conn)?,"external configuration journal unavailable");
    let (n,raw,d):(i64,Option<Vec<u8>>,String)=conn.query_row(
        "SELECT length(payload),CASE WHEN length(payload)<=?1 THEN payload END,digest FROM external_config_edit_pending WHERE id=1",
        [CAP],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).context("external configuration reservation absent")?;
    let raw=raw.context("external configuration receipt exceeds bound")?;
    ensure!(n==raw.len() as i64&&blake3::hash(&raw).to_hex().as_str()==d,"external configuration receipt corrupt; retained");
    let value=serde_json::from_slice(&raw)?;validate(&value)?;Ok(value)
}
/// Reserve before staging. A crash leaves a durable operation and old exact
/// expected file proof. Unknown stages cannot silently be recreated or deleted.
pub(crate) fn reserve(conn:&mut Connection,r:&Reservation)->Result<()>{reserve_with_checksum_projection(conn,r,None)}
pub(crate) fn reserve_with_checksum_projection(conn:&mut Connection,r:&Reservation,checksum:Option<ChecksumProjectionTransition>)->Result<()>{
    check_reservation(r)?;
    require_settled(conn)?;
    cloudsync_workspace_state::ensure_schema(conn,MODULE,VERSION,|tx|{tx.execute_batch(DDL)?;Ok(())})?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_settled(&tx)?;
    ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM external_config_edit_receipt WHERE operation=?1)",[&r.operation],|r|r.get::<_,bool>(0))?,
        "external configuration operation already recorded");
    if let Some(c)=&checksum{crate::workspace_policy_state::verify_external_checksum_projection(&tx,c)?;}
    let (raw,digest)=encode(&Pending::Reserved{value:r.clone(),checksum})?;
    ensure!(tx.execute("INSERT INTO external_config_edit_pending VALUES(1,?1,?2)",params![raw,digest])?==1,"external config reserve failed");
    tx.commit()?;Ok(())
}
/// Exact stage proof must become durable before moving either visible name.
pub(crate) fn prepare(conn:&mut Connection,p:&Prepared)->Result<()>{
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Pending::Reserved{value,checksum}=read_pending(&tx)?else{anyhow::bail!("external configuration reservation already prepared")};
    ensure!(value==p.expected,"external configuration reservation changed");
    if let Some(c)=&checksum{crate::workspace_policy_state::verify_external_checksum_projection(&tx,c)?;}
    let (raw,digest)=encode(&Pending::Prepared{value:p.clone(),checksum})?;
    ensure!(tx.execute("UPDATE external_config_edit_pending SET payload=?1,digest=?2 WHERE id=1",params![raw,digest])?==1,"external config stage receipt failed");
    tx.commit()?;Ok(())
}
/// Caller presents independently read-back exact new target and retained old
/// file proof. Record the old evidence as a completed receipt in the same
/// transaction that clears pending; no file is deleted here.
pub(crate) fn settle(conn:&mut Connection,p:&Prepared,actual_new:&FileSeal,actual_retired:&FileSeal)->Result<()>{
    check_prepared(p)?;
    ensure!(&p.next==actual_new&&&p.expected.old==actual_retired,"external configuration publication not independently verified");
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let pending=read_pending(&tx)?;
    let Pending::Prepared{value,checksum}=&pending else{anyhow::bail!("external configuration is not prepared")};
    ensure!(value==p,"external configuration pending proof changed");
    if let Some(c)=checksum{crate::workspace_policy_state::apply_external_checksum_projection(&tx,c)?;}
    let (raw,digest)=encode(&pending)?;
    ensure!(tx.execute("INSERT INTO external_config_edit_receipt VALUES(?1,?2,?3)",params![&p.expected.operation,raw,digest])?==1,"external config publication receipt failed");
    ensure!(tx.execute("DELETE FROM external_config_edit_pending WHERE id=1",[])?==1,"external config settlement lost pending row");
    tx.commit()?;Ok(())
}
/// This receipt must be armed before creating the first metadata stage.
pub(crate) fn reserve_fresh_route(conn:&mut Connection,r:&FreshRouteReservation)->Result<()>{
    check_fresh_route(r)?;
    require_settled(conn)?;
    cloudsync_workspace_state::ensure_schema(conn,MODULE,VERSION,|tx|{tx.execute_batch(DDL)?;Ok(())})?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_settled(&tx)?;
    crate::workspace_policy_state::verify_fresh_route_base(&tx,r)?;
    ensure!(!has_fresh_route_enrollment(&tx)?,"prior Direct route enrollment retained");
    ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM external_config_edit_receipt WHERE operation=?1)",[&r.operation],|row|row.get::<_,bool>(0))?,"fresh route operation already exists");
    let (raw,digest)=encode(&Pending::FreshRouteReserved{value:r.clone()})?;
    ensure!(tx.execute("INSERT INTO external_config_edit_pending VALUES(1,?1,?2)",params![raw,digest])?==1,"fresh route reservation failed");
    tx.commit()?;Ok(())
}
pub(crate) fn prepare_fresh_route(conn:&mut Connection,p:&FreshRoutePrepared)->Result<()>{
    check_fresh_prepared(p)?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(read_pending(&tx)?==Pending::FreshRouteReserved{value:p.expected.clone()},"fresh route reservation changed");
    crate::workspace_policy_state::verify_fresh_route_base(&tx,&p.expected)?;
    let (raw,digest)=encode(&Pending::FreshRoutePrepared{value:p.clone()})?;
    ensure!(tx.execute("UPDATE external_config_edit_pending SET payload=?1,digest=?2 WHERE id=1",params![raw,digest])?==1,"fresh route stage receipt failed");
    tx.commit()?;Ok(())
}
/// The native publisher independently reopens the visible target and supplies
/// its positive exact seal. The same SQL txn projects policy and closes pending.
pub(crate) fn settle_fresh_route(conn:&mut Connection,p:&FreshRoutePrepared,actual_new:&FileSeal,
    next:&crate::workspace_policy_state::ExplorerProcessorPolicyConfig,
    split:&crate::large_file_chunk_policy::LargeFileSplitPolicyV2)->Result<()>{
    check_fresh_prepared(p)?;
    ensure!(&p.next==actual_new,"fresh route publication unverified");
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let expected=Pending::FreshRoutePrepared{value:p.clone()};
    ensure!(read_pending(&tx)?==expected,"fresh route prepared evidence changed");
    crate::workspace_policy_state::apply_fresh_route_projection(&tx,&p.expected,next,split)?;
    ensure!(!has_fresh_route_enrollment(&tx)?,"prior Direct route enrollment retained");
    // A small schema marker, not a parallel policy/catalog table. Its presence
    // survives loss of both separately projected native route names.
    ensure!(tx.execute("INSERT INTO schema_versions(module,version) VALUES('direct_s3_route_enrollment',1)",[])?==1,
        "fresh route enrollment marker failed");
    let (raw,digest)=encode(&expected)?;
    ensure!(tx.execute("INSERT INTO external_config_edit_receipt VALUES(?1,?2,?3)",params![&p.expected.operation,raw,digest])?==1,"fresh route receipt failed");
    ensure!(tx.execute("DELETE FROM external_config_edit_pending WHERE id=1",[])?==1,"fresh route pending lost");
    tx.commit()?;Ok(())
}
fn enrollment_marker(conn:&Connection)->Result<bool>{
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module='direct_s3_route_enrollment'",[],|r|r.get(0)).optional()?;
    ensure!(version.is_none_or(|v|v==1),"unknown Direct catalog enrollment evidence");
    Ok(version.is_some())
}
fn fresh_receipt_id(conn:&Connection)->Result<Option<String>>{
    if !schema(conn)?{return Ok(None)}
    // Bound classification before decoding. The unique marker is an independent
    // witness, not authority to invent a new missing receipt.
    let mut q=conn.prepare("SELECT operation FROM external_config_edit_receipt
        WHERE CASE WHEN length(payload)<=?1 AND json_valid(CAST(payload AS TEXT))
          THEN json_extract(CAST(payload AS TEXT),'$.phase') END
        IN ('fresh_route_prepared','fresh_catalog_armed','fresh_catalog_ready') LIMIT 2")?;
    let ids=q.query_map([CAP],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(ids.len()<=1,"multiple Direct catalog enrollment receipts; retained");
    Ok(ids.into_iter().next())
}
pub(crate) fn has_fresh_route_enrollment(conn:&Connection)->Result<bool>{
    let marker=enrollment_marker(conn)?;
    let receipt=fresh_receipt_id(conn)?;
    ensure!(marker==receipt.is_some(),"Direct catalog enrollment marker/receipt inconsistent; retained");
    Ok(marker)
}
fn receipt(conn:&Connection,operation:&str)->Result<Pending>{
    ensure!(lower_hex(operation,32)&&schema(conn)?,"fresh route receipt unavailable");
    let (n,raw,d):(i64,Option<Vec<u8>>,String)=conn.query_row(
        "SELECT length(payload),CASE WHEN length(payload)<=?1 THEN payload END,digest FROM external_config_edit_receipt WHERE operation=?2",
        params![CAP,operation],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).context("fresh route receipt absent")?;
    let raw=raw.context("fresh route receipt too large")?;
    ensure!(n==raw.len()as i64&&blake3::hash(&raw).to_hex().as_str()==d,"fresh route receipt corrupt; retained");
    let value:Pending=serde_json::from_slice(&raw)?;validate(&value)?;
    ensure!(encode(&value)?.0==raw,"noncanonical fresh route receipt; retained");
    Ok(value)
}
fn replace_catalog_receipt(tx:&rusqlite::Transaction<'_>,op:&str,value:&Pending)->Result<(Vec<u8>,String)>{
    let(raw,digest)=encode(value)?;
    ensure!(tx.execute("UPDATE external_config_edit_receipt SET payload=?1,digest=?2 WHERE operation=?3",params![&raw,&digest,op])?==1,
        "fresh catalog receipt lost");
    Ok((raw,digest))
}
/// A distinct pending arm must precede first fixed catalog directory creation.
/// No implicit retry after a crash in the armed phase, even if absent by name.
pub(crate) fn arm_fresh_catalog(conn:&mut Connection,p:&FreshRoutePrepared)->Result<()>{
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_settled(&tx)?;
    ensure!(has_fresh_route_enrollment(&tx)?&&receipt(&tx,&p.expected.operation)?==Pending::FreshRoutePrepared{value:p.clone()},
        "fresh catalog is not a first unarmed enrollment");
    let armed=Pending::FreshCatalogArmed{value:p.clone()};
    let(raw,digest)=replace_catalog_receipt(&tx,&p.expected.operation,&armed)?;
    ensure!(tx.execute("INSERT INTO external_config_edit_pending VALUES(1,?1,?2)",params![raw,digest])?==1,"fresh catalog arm failed");
    tx.commit()?;Ok(())
}
pub(crate) fn settle_fresh_catalog(conn:&mut Connection,p:&FreshRoutePrepared,native_id:&str,acl:&str,initial:&FileSeal)->Result<()>{
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let armed=Pending::FreshCatalogArmed{value:p.clone()};
    ensure!(has_fresh_route_enrollment(&tx)?&&read_pending(&tx)?==armed&&receipt(&tx,&p.expected.operation)?==armed,
        "fresh catalog arm differs; retained");
    let ready=Pending::FreshCatalogReady{value:p.clone(),catalog_native:native_id.into(),catalog_acl:acl.into(),initial_catalog:initial.clone()};
    replace_catalog_receipt(&tx,&p.expected.operation,&ready)?;
    ensure!(tx.execute("DELETE FROM external_config_edit_pending WHERE id=1",[])?==1,"fresh catalog pending lost");
    tx.commit()?;Ok(())
}
pub(crate) fn require_ready_fresh_catalog(conn:&Connection,owner_digest:&str,native_id:&str,acl:&str)->Result<()>{
    require_settled(conn)?;
    ensure!(has_fresh_route_enrollment(conn)?,"registered Direct catalog enrollment missing; explicit migration required");
    let op=fresh_receipt_id(conn)?.context("fresh catalog receipt missing")?;
    let Pending::FreshCatalogReady{value,catalog_native,catalog_acl,..}=receipt(conn,&op)?else{
        anyhow::bail!("Direct catalog enrollment not terminal; exact recovery required")
    };
    ensure!(value.expected.owner_digest==owner_digest&&catalog_native==native_id&&catalog_acl==acl,
        "registered Direct catalog owner/root changed; retained");
    Ok(())
}
/// Reserve before any fresh catalog or route-file creation. The outer live
/// owner must have independently proved actual target absence and remote
/// qualification. Every generic reader already HOLDs this same pending row.
#[cfg(windows)]
pub(crate) fn reserve_initial_route(conn:&mut Connection,r:&InitialRouteReservation)->Result<()>{
    check_initial_route_reservation(r)?;require_settled(conn)?;
    cloudsync_workspace_state::ensure_schema(conn,MODULE,VERSION,|tx|{tx.execute_batch(DDL)?;Ok(())})?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;require_settled(&tx)?;
    ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM external_config_edit_receipt WHERE operation=?1)",[&r.operation],|r|r.get::<_,bool>(0))?,"initial route operation already recorded");
    crate::workspace_policy_state::verify_initial_route_promotion(&tx,&r.policy)?;
    let(raw,digest)=encode(&Pending::InitialRouteReserved{value:r.clone()})?;
    ensure!(tx.execute("INSERT INTO external_config_edit_pending VALUES(1,?1,?2)",params![raw,digest])?==1,"initial route reservation failed");
    tx.commit()?;Ok(())
}
/// The caller presents the actual created canonical catalog directory/file and
/// exact CREATE_NEW route stage, flushed and independently read back. Persist
/// that proof before publishing the visible route name.
#[cfg(windows)]
pub(crate) fn prepare_initial_route(conn:&mut Connection,p:&InitialRoutePrepared)->Result<()>{
    check_initial_route_prepared(p)?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Pending::InitialRouteReserved{value}=read_pending(&tx)?else{anyhow::bail!("initial route not at exact reservation phase")};
    ensure!(value==p.expected,"initial route reservation changed");
    crate::workspace_policy_state::verify_initial_route_promotion(&tx,&p.expected.policy)?;
    let(raw,digest)=encode(&Pending::InitialRoutePrepared{value:p.clone()})?;
    ensure!(tx.execute("UPDATE external_config_edit_pending SET payload=?1,digest=?2 WHERE id=1",params![raw,digest])?==1,"initial route prepare failed");
    tx.commit()?;Ok(())
}
/// Only the actual live owner may supply these independently re-observed
/// physical witnesses. Policy, monotonic phase 2, receipt and pending removal
/// are ONE SQLite transaction. Any failure leaves durable pending evidence;
/// ordinary dispatch may not fall back to Raw, or silently retry the creation.
#[cfg(windows)]
pub(crate) fn settle_initial_route(conn:&mut Connection,p:&InitialRoutePrepared,actual_new:&FileSeal,
    actual_catalog_parent:(&str,&str),actual_catalog:&FileSeal,
    next:&crate::workspace_policy_state::InitialRoutePolicyProjection)->Result<()>{
    check_initial_route_prepared(p)?;
    ensure!(&p.next==actual_new&&&p.catalog==actual_catalog
        &&actual_catalog_parent==(p.catalog_parent_native.as_str(),p.catalog_parent_acl.as_str()),"initial route/catalog publication proof differs");
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let pending=read_pending(&tx)?;
    let Pending::InitialRoutePrepared{value}=&pending else{anyhow::bail!("initial route not prepared")};
    ensure!(value==p,"initial route prepared evidence changed");
    crate::workspace_policy_state::apply_initial_route_promotion(&tx,&p.expected.policy,next)?;
    let(raw,digest)=encode(&pending)?;
    ensure!(tx.execute("INSERT INTO external_config_edit_receipt VALUES(?1,?2,?3)",params![&p.expected.operation,raw,digest])?==1,"initial route positive receipt failed");
    ensure!(tx.execute("DELETE FROM external_config_edit_pending WHERE id=1",[])?==1,"initial route settlement lost pending row");
    tx.commit()?;Ok(())
}
/// Reopening a phase-2 owner must find exactly one positive, canonical initial
/// route receipt for its immutable original marker. A missing or corrupt
/// receipt is not a legacy/no-route fallback. No metadata is created here.
#[cfg(windows)]
pub(crate) fn read_initial_route_receipt(conn:&Connection,original_digest:&str)->Result<InitialRoutePrepared>{
    require_settled(conn)?;ensure!(schema(conn)?,"promoted Direct route receipt authority absent");
    // Exactly one initial route creation is possible per original workspace.
    // All reads are from the same state authority snapshot at registered open.
    let mut q=conn.prepare("SELECT operation,length(payload),CASE WHEN length(payload)<=?1 THEN payload END,digest FROM external_config_edit_receipt WHERE json_extract(CAST(payload AS TEXT),'$.phase')='initial_route_prepared'")?;
    let mut rows=q.query([CAP])?;
    let item=rows.next()?.context("positive initial route receipt absent")?;
    let(operation,n,raw,digest):(String,i64,Option<Vec<u8>>,String)=(item.get(0)?,item.get(1)?,item.get(2)?,item.get(3)?);
    let raw=raw.context("initial route receipt metadata exceeds bound")?;
    ensure!(rows.next()?.is_none()&&n==raw.len()as i64&&blake3::hash(&raw).to_hex().as_str()==digest,"initial route receipt ambiguous or corrupt");
    let pending:Pending=serde_json::from_slice(&raw)?;validate(&pending)?;
    ensure!(serde_json::to_vec(&pending)?==raw,"noncanonical initial route receipt");
    let Pending::InitialRoutePrepared{value}=pending else{anyhow::bail!("initial route receipt type differs")};
    ensure!(value.expected.operation==operation&&value.expected.policy.original_digest==original_digest,"initial route receipt belongs to another original owner");
    Ok(value)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn proof()->(Reservation,Prepared){
        let old=FileSeal{native_id:format!("{}:{}","a".repeat(16),"b".repeat(32)),bytes:20,b3:"c".repeat(64),acl:"d".repeat(64)};
        let r=Reservation{operation:"e".repeat(32),owner_digest:"f".repeat(64),path_digest:"1".repeat(64),parent_native:format!("{}:{}","a".repeat(16),"2".repeat(32)),parent_acl:"3".repeat(64),old,new_len:25,new_b3:"4".repeat(64)};
        let p=Prepared{expected:r.clone(),next:FileSeal{native_id:format!("{}:{}","a".repeat(16),"5".repeat(32)),bytes:r.new_len,b3:r.new_b3.clone(),acl:r.old.acl.clone()}};
        (r,p)
    }
    #[test]
    fn pending_reservation_stage_and_settlement_are_durable_metadata_only()->Result<()>{
        let t=tempfile::tempdir()?;let mut c=cloudsync_workspace_state::open(t.path())?;
        require_settled(&c)?;
        let (r,p)=proof();reserve(&mut c,&r)?;assert!(require_settled(&c).is_err());
        drop(c);let mut c=cloudsync_workspace_state::open_existing(t.path())?;
        assert!(require_settled(&c).is_err());assert!(reserve(&mut c,&r).is_err());
        let mut wrong=p.clone();wrong.next.native_id=r.old.native_id.clone();assert!(prepare(&mut c,&wrong).is_err());
        prepare(&mut c,&p)?;assert!(prepare(&mut c,&p).is_err());
        drop(c);let mut c=cloudsync_workspace_state::open_existing(t.path())?;
        assert!(settle(&mut c,&p,&r.old,&p.next).is_err());assert!(require_settled(&c).is_err());
        settle(&mut c,&p,&p.next,&r.old)?;require_settled(&c)?;
        assert!(reserve(&mut c,&r).is_err());
        let count:i64=c.query_row("SELECT COUNT(*) FROM external_config_edit_receipt",[],|r|r.get(0))?;assert_eq!(count,1);Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn initial_route_positive_receipt_policy_and_phase_two_are_one_transaction()->Result<()>{
        use crate::{allow_roots::Binding,processor_family::ProcessorFamily,processor_family_gate::RegisteredWorkspaceRoute,
            workspaces::Registry,model,index::Index,remote_store::Config,processor_policy::{Policy,Effective},
            large_file_chunk_policy::{LargeFileSplitPolicyV2,SplitSettingV2},
            direct_s3_processor_route::{DirectS3RouteEnableRequest,RouteLimitsConfig}};
        let t=tempfile::tempdir()?;let base=t.path().canonicalize()?;
        let root=base.join("root");let state=base.join("state");let remote=base.join("remote");
        std::fs::create_dir(&root)?;std::fs::create_dir(&remote)?;
        let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":remote.to_string_lossy()}}))?;
        let registry=Registry::owned_fixture(&t)?;
        let registered=RegisteredWorkspaceRoute::preflight_in(registry,"initial-route-atomic",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,true)?;
        let(w,verified)=registered.open(&cfg)?;let db=Index::open(&w.state.join("direct.db"),&w.root)?;
        // DB contract fixture only: actual native index/typed owner, synthetic
        // authentication and physical file seals. Never a real provider grant.
        let scope=model::digest(b"isolated transaction fixture only");
        let original=crate::direct_initial_layout::NativeIndexProof::observe(&w,&db,&scope)?;
        crate::direct_initial_layout::create_original(&w,&verified,&cfg,&original)?;
        let mark=crate::direct_initial_layout::inspect(&w,||crate::direct_initial_layout::NativeIndexProof::observe(&w,&db,&scope))?.unwrap();
        let marker=mark.require_eligible()?.to_owned();
        let binding=Binding::new("direct",&db.epoch()?,&model::digest(b"actual fixture binding")).map_err(|e|anyhow::anyhow!("{e:?}"))?;
        let owner=crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_binding(&w.root,&w.state)?;
        let policy=Policy::new(binding.clone(),Effective{pack:true,..Effective::default()},vec![])?;
        let split=LargeFileSplitPolicyV2::new(binding.clone(),1,SplitSettingV2::Off,vec![])?;
        let request=DirectS3RouteEnableRequest{expected_selection_revision:0,policy,split,pack_target_bytes:8*1024*1024,limits:RouteLimitsConfig::standard_large(),
            key_params:None,master_key_env:None,master_key_override:None,repo_id:None,owner_incarnation:None,remote_epoch:None};
        let mut route=request.build_config(&binding,&cfg.destination_fingerprint()?)?;
        let (policy,next)=crate::workspace_policy_state::prepare_initial_route_promotion_policy(&w,&owner,&mut route,&marker)?;
        let mut c=crate::workspace_policy_state::open_initial_pair_for_owned_seed(&w)?;
        let r=InitialRouteReservation{operation:model::new_id(),owner_digest:"a".repeat(64),path_digest:"b".repeat(64),catalog_path_digest:"c".repeat(64),
            parent_native:format!("{}:{}","1".repeat(16),"2".repeat(32)),parent_acl:"d".repeat(64),new_len:19,new_b3:"e".repeat(64),catalog_len:21,catalog_b3:"f".repeat(64),policy};
        let p=InitialRoutePrepared{expected:r.clone(),next:FileSeal{native_id:format!("{}:{}","1".repeat(16),"3".repeat(32)),bytes:r.new_len,b3:r.new_b3.clone(),acl:"4".repeat(64)},
            catalog_parent_native:format!("{}:{}","1".repeat(16),"5".repeat(32)),catalog_parent_acl:"6".repeat(64),catalog:FileSeal{native_id:format!("{}:{}","1".repeat(16),"7".repeat(32)),bytes:r.catalog_len,b3:r.catalog_b3.clone(),acl:"8".repeat(64)}};
        let old=|c:&Connection|->Result<(Option<Vec<u8>>,Option<Vec<u8>>,i64,i64)>{
            let (p,s)=c.query_row("SELECT policy,split FROM processor_policy_bundle WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
            let phase=c.query_row("SELECT phase FROM direct_initial_layout WHERE id=1",[],|r|r.get(0))?;
            let receipts=if schema(c)?{c.query_row("SELECT COUNT(*) FROM external_config_edit_receipt",[],|r|r.get(0))?}else{0};Ok((p,s,phase,receipts))};
        let before=old(&c)?;
        let mut forged=r.clone();forged.policy.original_digest="9".repeat(64);assert!(reserve_initial_route(&mut c,&forged).is_err());assert_eq!(old(&c)?,before);
        reserve_initial_route(&mut c,&r)?;assert!(require_settled(&c).is_err());
        assert!(crate::direct_initial_layout::consume_before_ordinary(&w,&mark).is_err());assert_eq!(old(&c)?,before);
        let mut foreign=p.clone();foreign.catalog.b3="a".repeat(64);assert!(prepare_initial_route(&mut c,&foreign).is_err());
        prepare_initial_route(&mut c,&p)?;drop(c);
        let mut c=cloudsync_workspace_state::open_existing(&w.state)?;
        assert!(require_settled(&c).is_err());assert_eq!(old(&c)?,before);
        assert!(settle_initial_route(&mut c,&p,&p.next,(&p.catalog_parent_native,&p.catalog_parent_acl),&foreign.catalog,&next).is_err());
        // Force the final receipt insertion to fail AFTER policy and phase CAS.
        // SQLite must roll the entire transaction back, keeping exact pending.
        c.execute_batch("CREATE TEMP TRIGGER force_receipt_failure BEFORE INSERT ON main.external_config_edit_receipt BEGIN SELECT RAISE(ABORT,'fixture receipt failure'); END")?;
        assert!(settle_initial_route(&mut c,&p,&p.next,(&p.catalog_parent_native,&p.catalog_parent_acl),&p.catalog,&next).is_err());
        assert_eq!(old(&c)?,before);assert!(require_settled(&c).is_err());
        c.execute_batch("DROP TRIGGER force_receipt_failure")?;
        // This is an explicit unit-test exact known-rollback retry; production
        // callers do not automatically replay an unknown publication.
        settle_initial_route(&mut c,&p,&p.next,(&p.catalog_parent_native,&p.catalog_parent_acl),&p.catalog,&next)?;
        let after=old(&c)?;assert!(after.0.is_some()&&after.1.is_some());assert_eq!((after.2,after.3),(2,1));require_settled(&c)?;
        assert_eq!(read_initial_route_receipt(&c,&marker)?,p);
        assert!(read_initial_route_receipt(&c,&"9".repeat(64)).is_err());
        let mut replay=r.clone();replay.operation=model::new_id();assert!(reserve_initial_route(&mut c,&replay).is_err());assert_eq!(old(&c)?,after);
        let(_,restored)=crate::direct_initial_layout::observe_registered(&w,||panic!("promoted read must not reobserve native initial proof"))?;
        assert_eq!(restored.as_ref(),Some(&p));
        c.execute("DELETE FROM external_config_edit_receipt WHERE operation=?1",[&r.operation])?;
        assert!(crate::direct_initial_layout::observe_registered(&w,||panic!("missing proof cannot recreate" )).is_err());
        Ok(())
    }
    #[test]
    fn orphan_schema_or_unknown_version_does_not_autoinitialize()->Result<()>{
        let t=tempfile::tempdir()?;let mut c=cloudsync_workspace_state::open(t.path())?;
        c.execute_batch("CREATE TABLE external_config_edit_pending(id INTEGER)")?;
        assert!(require_settled(&c).is_err());assert!(reserve(&mut c,&proof().0).is_err());
        let n:i64=c.query_row("SELECT COUNT(*) FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0))?;assert_eq!(n,0);Ok(())
    }
}
