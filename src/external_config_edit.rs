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
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="phase",rename_all="snake_case",deny_unknown_fields)]
enum Pending{
    FreshRouteReserved{value:FreshRouteReservation},
    FreshRoutePrepared{value:FreshRoutePrepared},
    FreshCatalogArmed{value:FreshRoutePrepared},
    FreshCatalogReady{value:FreshRoutePrepared,catalog_native:String,catalog_acl:String,initial_catalog:FileSeal},
    Reserved{value:Reservation,#[serde(default,skip_serializing_if="Option::is_none")] checksum:Option<ChecksumProjectionTransition>},
    Prepared{value:Prepared,#[serde(default,skip_serializing_if="Option::is_none")] checksum:Option<ChecksumProjectionTransition>},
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
    #[test]
    fn orphan_schema_or_unknown_version_does_not_autoinitialize()->Result<()>{
        let t=tempfile::tempdir()?;let mut c=cloudsync_workspace_state::open(t.path())?;
        c.execute_batch("CREATE TABLE external_config_edit_pending(id INTEGER)")?;
        assert!(require_settled(&c).is_err());assert!(reserve(&mut c,&proof().0).is_err());
        let n:i64=c.query_row("SELECT COUNT(*) FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0))?;assert_eq!(n,0);Ok(())
    }
}
