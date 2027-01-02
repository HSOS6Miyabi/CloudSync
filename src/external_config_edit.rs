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
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(tag="phase",rename_all="snake_case",deny_unknown_fields)]
enum Pending{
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
