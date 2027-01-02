//! Shared metadata-only ordinary transfer intent. No provider ticket,
//! credential, payload or private file snapshot belongs in this journal.
//! The caller owns actual transport/physical proof and derived Index CAS.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Serialize,de::DeserializeOwned};
const MAX_META:usize=64*1024;
fn hex(s:&str,n:usize)->bool{s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn valid_target(target:&str)->bool{
    !target.is_empty()&&target.len()<=8192&&!target.contains(['\0','\\'])&&
        target.split('/').all(|p|!p.is_empty()&&p!="."&&p!="..")
}
/// Match native case-insensitive path components. The SQLite folded index
/// remains a cheap conservative guard; use native ordinal comparison as
/// well because Unicode lowercase mapping is not Windows name equivalence.
pub fn native_component_equal(a:&str,b:&str)->Result<bool>{
    #[cfg(windows)]{
        use windows_sys::Win32::Globalization::{CompareStringOrdinal,CSTR_EQUAL};
        let a:Vec<u16>=a.encode_utf16().collect();let b:Vec<u16>=b.encode_utf16().collect();
        let al=i32::try_from(a.len())?;let bl=i32::try_from(b.len())?;
        let result=unsafe{CompareStringOrdinal(a.as_ptr(),al,b.as_ptr(),bl,1)};
        ensure!(result!=0,"native path case comparison unavailable");
        Ok(result==CSTR_EQUAL)
    }
    #[cfg(not(windows))]{Ok(a.to_lowercase()==b.to_lowercase())}
}
fn native_overlap(a:&str,b:&str)->Result<bool>{
    ensure!(valid_target(a)&&valid_target(b),"invalid durable transfer path");
    for (a,b) in a.split('/').zip(b.split('/')){if !native_component_equal(a,b)?{return Ok(false)}}
    Ok(true)
}
fn native_active_overlap(conn:&Connection,scope:&str,target:&str)->Result<bool>{
    let mut q=conn.prepare("SELECT target FROM transfer_intent WHERE scope=?1 AND phase<5")?;
    let mut rows=q.query([scope])?;
    while let Some(row)=rows.next()?{let path:String=row.get(0)?;if native_overlap(&path,target)?{return Ok(true)}}
    Ok(false)
}
fn raw<T:Serialize>(v:&T)->Result<(Vec<u8>,String)>{
    let b=serde_json::to_vec(v)?;ensure!(b.len()<=MAX_META,"transfer metadata bound");
    let h=blake3::hash(&b).to_hex().to_string();Ok((b,h))
}
fn decoded<T:DeserializeOwned+Serialize>(b:&[u8],h:&str)->Result<T>{
    ensure!(b.len()<=MAX_META&&hex(h,64)&&blake3::hash(b).to_hex().as_str()==h,"transfer metadata corrupt");
    let m:T=serde_json::from_slice(b)?;ensure!(raw(&m)?.0==b,"transfer metadata noncanonical");Ok(m)
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i64)]
pub enum TransferPhase{Prepared=0,Armed=1,Positive=2,Unknown=3,Verified=4,Projected=5,KnownUnpublished=6}
impl TransferPhase{
    fn decode(n:i64)->Result<Self>{Ok(match n{0=>Self::Prepared,1=>Self::Armed,2=>Self::Positive,3=>Self::Unknown,4=>Self::Verified,5=>Self::Projected,6=>Self::KnownUnpublished,_=>anyhow::bail!("unknown durable transfer phase")})}
}
/// These are observations, not authorizations to dispatch or replay.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum TransportObservation { Positive, Unknown }
/// A read-only qualified state snapshot must use the actual workspace-state
/// authority opener. Missing component is safe only if no orphan table exists.
/// A verified-but-unprojected row also blocks index auto-rebuild.
pub fn has_pending_evidence(conn:&Connection)->Result<bool>{
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module='transfer_intent'",[],|r|r.get(0)).optional()?;
    let count:i64=conn.query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('transfer_intent','transfer_unpublished_summary') AND type='table'",[],|r|r.get(0))?;
    match version {
        None=>{ensure!(count==0,"orphaned transfer authority");Ok(false)},
        Some(1)=>{ensure!(count==2,"transfer authority schema incomplete");
            Ok(conn.query_row("SELECT EXISTS(SELECT 1 FROM transfer_intent WHERE phase<5 OR phase NOT BETWEEN 0 AND 6)",[],|r|r.get(0))?)},
        _=>anyhow::bail!("unknown durable transfer component version"),
    }
}
#[derive(Debug)]
pub struct PendingTransferOverlap;
impl std::fmt::Display for PendingTransferOverlap{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("unresolved durable transfer overlaps target/remote alias")
    }
}
impl std::error::Error for PendingTransferOverlap{}
pub struct TransferIntentJournal{conn:Connection,scope:String}
pub struct TransferIntent<S,O,V>{pub target:String,pub slot:String,pub object:Option<String>,pub phase:TransferPhase,pub source:S,pub outcome:Option<O>,pub verified:Option<V>,pub projection:Option<String>}
impl TransferIntentJournal{
    /// Exact owner-provided shared state.db connection. Scope is the actual
    /// backend account/root authority digest; not a filename or wire nonce.
    pub fn open(mut conn:Connection,scope:&str)->Result<Self>{
        ensure!(hex(scope,64),"invalid durable transfer scope");
        crate::ensure_schema(&mut conn,"transfer_intent",1,|tx|{
            tx.execute_batch("CREATE TABLE transfer_intent(
                scope TEXT NOT NULL,op TEXT NOT NULL,target TEXT NOT NULL,target_guard TEXT NOT NULL,slot_key TEXT NOT NULL CHECK(length(slot_key)=64),object_key TEXT,
                source BLOB NOT NULL CHECK(length(source)<=65536),source_b3 TEXT NOT NULL CHECK(length(source_b3)=64),
                phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 6),outcome BLOB,outcome_b3 TEXT,
                verified BLOB,verified_b3 TEXT,projection TEXT,
                PRIMARY KEY(scope,op),
                CHECK((outcome IS NULL)=(outcome_b3 IS NULL)),CHECK((verified IS NULL)=(verified_b3 IS NULL)),
                CHECK(outcome IS NULL OR length(outcome)<=65536),CHECK(verified IS NULL OR length(verified)<=65536),
                CHECK((phase>=2)=(outcome IS NOT NULL)),CHECK((phase IN (4,5))=(verified IS NOT NULL)),
                CHECK((phase=5)=(projection IS NOT NULL))) WITHOUT ROWID;
                CREATE UNIQUE INDEX transfer_intent_active_target ON transfer_intent(scope,target_guard) WHERE phase<5;
                CREATE UNIQUE INDEX transfer_intent_active_slot ON transfer_intent(scope,slot_key) WHERE phase<5;
                CREATE UNIQUE INDEX transfer_intent_active_object ON transfer_intent(scope,object_key) WHERE phase<5 AND object_key IS NOT NULL;
                CREATE TABLE transfer_unpublished_summary(scope TEXT NOT NULL,target_guard TEXT NOT NULL,
                     count INTEGER NOT NULL CHECK(count>0),latest_op TEXT NOT NULL,latest_b3 TEXT NOT NULL,
                     PRIMARY KEY(scope,target_guard)) WITHOUT ROWID;")?;
            Ok(())
        })?;Ok(Self{conn,scope:scope.into()})
    }
    /// The source is exact logical native identity, extent/digest and expected
    /// provider revision from the caller's actual proof. New path aliases must
    /// include the same existing remote object_key (no fresh nonce bypass).
    pub fn prepare<S:Serialize>(&mut self,op:&str,target:&str,slot:&str,object:Option<&str>,source:&S)->Result<()>{
        ensure!(hex(op,32)||hex(op,64),"invalid transfer operation");
        ensure!(valid_target(target)&&hex(slot,64)&&object.is_none_or(|h|hex(h,64)),
            "invalid transfer target/object identity");
        let (source,b3)=raw(source)?;
        let guard=target.to_lowercase();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // A directory operation must not conceal an unresolved descendant.
        // Compare components, not SQL LIKE patterns (user names may contain %).
        let overlap:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM transfer_intent
            WHERE scope=?1 AND phase<5 AND (target_guard=?2 OR
            substr(target_guard,1,length(?2)+1)=?2||'/' OR
            substr(?2,1,length(target_guard)+1)=target_guard||'/'))",
            params![self.scope,guard],|r|r.get(0))?;
        if overlap||native_active_overlap(&tx,&self.scope,target)?{return Err(PendingTransferOverlap.into())}
        let remote_overlap:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM transfer_intent WHERE scope=?1 AND phase<5 AND (slot_key=?2 OR object_key=?3))",
            params![self.scope,slot,object],|r|r.get(0))?;
        if remote_overlap{return Err(PendingTransferOverlap.into())}
        tx.execute("INSERT INTO transfer_intent(scope,op,target,target_guard,slot_key,object_key,source,source_b3,phase)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,0)",params![self.scope,op,target,guard,slot,object,source,b3])?;
        tx.commit()?;Ok(())
    }
    /// Must commit before the first potentially publishing request. Calling
    /// again after process loss is not an implicit replay authorization.
    pub fn arm<S:Serialize>(&mut self,op:&str,source:&S)->Result<()>{
        let(s,h)=raw(source)?;let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE transfer_intent SET phase=1 WHERE scope=?1 AND op=?2 AND phase=0 AND source=?3 AND source_b3=?4",
            params![self.scope,op,s,h])?==1,"transfer arm CAS refused");
        tx.commit()?;Ok(())
    }
    /// A transport outcome is provider-native actual evidence, not a guessed
    /// new revision after response loss. Unknown keeps target and object held.
    pub fn record_outcome<S:Serialize,O:Serialize>(&mut self,op:&str,source:&S,outcome:&O,observation:TransportObservation)->Result<()>{
        let(s,h)=raw(source)?;let(o,oh)=raw(outcome)?;let phase=match observation{TransportObservation::Positive=>2,TransportObservation::Unknown=>3};
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE transfer_intent SET phase=?5,outcome=?6,outcome_b3=?7 WHERE scope=?1 AND op=?2 AND phase=1 AND source=?3 AND source_b3=?4",
            params![self.scope,op,s,h,phase,o,oh])?==1,"transfer outcome CAS refused");
        tx.commit()?;Ok(())
    }
    /// Actual positive or independently qualified recovery proof. Preserve
    /// original outcome bytes, including an explicit ambiguous response.
    pub fn verified<S:Serialize,O:Serialize,V:Serialize>(&mut self,op:&str,source:&S,outcome:&O,verification:&V)->Result<()>{
        let(s,h)=raw(source)?;let(o,oh)=raw(outcome)?;let(v,vh)=raw(verification)?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE transfer_intent SET phase=4,verified=?7,verified_b3=?8 WHERE scope=?1 AND op=?2
            AND phase IN (2,3) AND source=?3 AND source_b3=?4 AND outcome=?5 AND outcome_b3=?6",
            params![self.scope,op,s,h,o,oh,v,vh])?==1,"transfer verification CAS refused");
        tx.commit()?;Ok(())
    }
    /// Durable confirmed receipt precedes the caller's derived index write.
    /// Release only after actual exact projection readback, never request ack.
    pub fn projected<V:Serialize>(&mut self,op:&str,verification:&V,projection:&str)->Result<()>{
        ensure!(hex(projection,64),"transfer projection digest invalid");
        let(v,vh)=raw(verification)?;let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE transfer_intent SET phase=5,projection=?5 WHERE scope=?1 AND op=?2 AND phase=4 AND verified=?3 AND verified_b3=?4",
            params![self.scope,op,v,vh,projection])?==1,"transfer projection CAS refused");
        tx.commit()?;Ok(())
    }
    /// Caller must have actual prepublication proof: no dispatched mutation
    /// (Prepared) or the protocol's typed positively-unpublished result
    /// (Armed). A Positive/Unknown row cannot be retired through this path.
    /// Coalesce only older terminal known-unpublished attempts for this target
    /// into a bounded count and latest proof; preserve every unresolved row.
    pub fn abandon_prepared<S:Serialize,P:Serialize>(&mut self,op:&str,source:&S,proof:&P)->Result<()>{
        self.finish_unpublished(op,source,proof,TransferPhase::Prepared)
    }
    /// Only the actual driver's typed positive non-publication proof qualifies.
    /// This storage primitive records that evidence; it cannot itself infer
    /// non-publication from a timeout, HTTP failure, missing object or age.
    pub fn record_confirmed_unpublished<S:Serialize,P:Serialize>(&mut self,op:&str,source:&S,proof:&P)->Result<()>{
        self.finish_unpublished(op,source,proof,TransferPhase::Armed)
    }
    /// Only callable after an explicit user review digest + confirmation
    /// (`wps-pending-clear --confirm-user-decision`). Removes only an exact
    /// unconfirmed (`phase < 4`) operation for this scope so restart does not
    /// resurrect a user-cleared pending upload.
    pub fn clear_user_confirmed(&mut self,op:&str)->Result<bool>{
        ensure!(hex(op,32)||hex(op,64),"invalid transfer operation");
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed=tx.execute("DELETE FROM transfer_intent WHERE scope=?1 AND op=?2 AND phase<4",params![self.scope,op])?;
        tx.commit()?;
        Ok(changed>0)
    }
    fn finish_unpublished<S:Serialize,P:Serialize>(&mut self,op:&str,source:&S,proof:&P,expected:TransferPhase)->Result<()>{
        let(s,h)=raw(source)?;let(p,ph)=raw(proof)?;
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target:String=tx.query_row("SELECT target_guard FROM transfer_intent WHERE scope=?1 AND op=?2 AND phase=?5
            AND source=?3 AND source_b3=?4",params![self.scope,op,s,h,expected as i64],|r|r.get(0)).context("no exact unpublished transfer candidate")?;
        ensure!(tx.execute("UPDATE transfer_intent SET phase=6,outcome=?5,outcome_b3=?6 WHERE scope=?1 AND op=?2 AND phase=?7
            AND source=?3 AND source_b3=?4",params![self.scope,op,s,h,p,ph,expected as i64])?==1,"unpublished transfer CAS refused");
        tx.execute("INSERT INTO transfer_unpublished_summary VALUES(?1,?2,1,?3,?4)
            ON CONFLICT(scope,target_guard) DO UPDATE SET count=count+1,latest_op=excluded.latest_op,latest_b3=excluded.latest_b3",
            params![self.scope,target,op,ph])?;
        tx.execute("DELETE FROM transfer_intent WHERE scope=?1 AND target_guard=?2 AND phase=6 AND op<>?3",
            params![self.scope,target,op])?;
        tx.commit()?;Ok(())
    }
    /// Check all relevant aliases before mutating a directory, renaming, or
    /// deleting. Caller canonicalizes actual provider slot and object IDs.
    pub fn require_clear(&self,target:&str,slot:Option<&str>,object:Option<&str>)->Result<()>{
        ensure!(valid_target(target)&&slot.is_none_or(|h|hex(h,64))&&object.is_none_or(|h|hex(h,64)),"invalid transfer alias query");
        let guard=target.to_lowercase();
        let found:bool=self.conn.query_row("SELECT EXISTS(SELECT 1 FROM transfer_intent WHERE scope=?1 AND phase<5
          AND (target_guard=?2 OR substr(target_guard,1,length(?2)+1)=?2||'/' OR
          substr(?2,1,length(target_guard)+1)=target_guard||'/' OR slot_key=?3 OR object_key=?4))",
          params![self.scope,guard,slot,object],|r|r.get(0))?;
        if found||native_active_overlap(&self.conn,&self.scope,target)?{return Err(PendingTransferOverlap.into())}Ok(())
    }
    /// Enumerate active ops strictly scoped to this actual owner. This is
    /// metadata only and readback never creates another operation.
    pub fn active_operations(&self)->Result<Vec<String>>{
        let mut q=self.conn.prepare("SELECT op FROM transfer_intent WHERE scope=?1 AND phase<5 ORDER BY op")?;
        let rows=q.query_map([&self.scope],|r|r.get::<_,String>(0))?;
        let result=rows.collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(result.iter().all(|op|hex(op,32)||hex(op,64)),"invalid active transfer operation identity");
        Ok(result)
    }
    pub fn load<S:Serialize+DeserializeOwned,O:Serialize+DeserializeOwned,V:Serialize+DeserializeOwned>(&self,op:&str)->Result<TransferIntent<S,O,V>>{
        let(t,slot,k,phase,s,sh,o,oh,v,vh,p):(String,String,Option<String>,i64,Vec<u8>,String,Option<Vec<u8>>,Option<String>,Option<Vec<u8>>,Option<String>,Option<String>)=
            self.conn.query_row("SELECT target,slot_key,object_key,phase,source,source_b3,outcome,outcome_b3,verified,verified_b3,projection FROM transfer_intent WHERE scope=?1 AND op=?2",
                params![self.scope,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?)))?;
        let phase=TransferPhase::decode(phase)?;
        ensure!(hex(&slot,64)&&k.as_ref().is_none_or(|h|hex(h,64))&&o.is_some()==oh.is_some()&&v.is_some()==vh.is_some()&&p.is_some()==(phase==TransferPhase::Projected)
            &&p.as_ref().is_none_or(|h|hex(h,64))
            &&o.is_some()==((phase as i64)>=2)&&v.is_some()==matches!(phase,TransferPhase::Verified|TransferPhase::Projected),"durable transfer receipt inconsistent");
        Ok(TransferIntent{target:t,slot,object:k,phase,source:decoded(&s,&sh)?,
            outcome:o.zip(oh).map(|(b,h)|decoded(&b,&h)).transpose()?,
            verified:v.zip(vh).map(|(b,h)|decoded(&b,&h)).transpose()?,projection:p})
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};
    #[cfg(windows)]
    #[test]fn actual_windows_ordinal_alias_refuses_unicode_target_overlap()->Result<()>{
        let temp=tempfile::tempdir()?;let mut j=TransferIntentJournal::open(crate::open(temp.path())?,&"a".repeat(64))?;
        let s=json!({"source":"actual"});let a="Root/I";let b="root/ı";
        // The actual native comparison, not an assumed Unicode table,
        // determines whether this pair is equivalent on this Windows build.
        let equal=native_component_equal("I","ı")?;
        j.prepare(&"b".repeat(32),a,&"1".repeat(64),None,&s)?;
        let result=j.prepare(&"c".repeat(32),b,&"2".repeat(64),None,&s);
        assert_eq!(result.is_err(),equal);
        assert!(j.require_clear("root/i/child",None,None).is_err());Ok(())
    }
    #[test]fn armed_unknown_survives_restart_and_holds_path_or_object_alias()->Result<()>{
        let temp=tempfile::tempdir()?;let scope="a".repeat(64);let op="b".repeat(32);let next="c".repeat(32);let object="d".repeat(64);
        let source=json!({"hash":"actual logical","size":512*1024*1024});let lost=json!({"ambiguous":true});let actual=json!({"verified_remote_version":9});
        let open=||TransferIntentJournal::open(crate::open(temp.path())?,&scope);
        {let mut j=open()?;j.prepare(&op,"A/File",&"1".repeat(64),Some(&object),&source)?;j.arm(&op,&source)?;}
        {let mut j=open()?;assert!(j.arm(&op,&source).is_err());assert!(j.prepare(&next,"a/file",&"2".repeat(64),None,&source).is_err());assert!(j.prepare(&next,"a",&"2".repeat(64),None,&source).is_err());assert!(j.prepare(&next,"a/file/child",&"2".repeat(64),None,&source).is_err());
         assert!(j.prepare(&next,"Different/File",&"2".repeat(64),Some(&object),&source).is_err());assert!(j.prepare(&next,"Different/File",&"1".repeat(64),None,&source).is_err());j.record_outcome(&op,&source,&lost,TransportObservation::Unknown)?;}
        {let mut j=open()?;assert!(j.record_confirmed_unpublished(&op,&source,&json!({"claimed":true})).is_err());
         let r=j.load::<Value,Value,Value>(&op)?;assert_eq!(r.phase,TransferPhase::Unknown);assert_eq!(r.outcome,Some(lost.clone()));
         j.verified(&op,&source,&lost,&actual)?;assert!(j.prepare(&next,"a/file",&"2".repeat(64),None,&source).is_err());
         j.projected(&op,&actual,&"e".repeat(64))?;j.prepare(&next,"a/file",&"2".repeat(64),Some(&object),&source)?;Ok(())}
    }
    #[test]fn rebuild_detection_preserves_unknown_and_detects_orphan_tables()->Result<()>{
        let temp=tempfile::tempdir()?;let c=crate::open(temp.path())?;assert!(!has_pending_evidence(&c)?);
        let mut j=TransferIntentJournal::open(c,&"a".repeat(64))?;
        let s=json!({"source":"actual"});let op="b".repeat(32);
        j.prepare(&op,"File",&"1".repeat(64),None,&s)?;assert!(has_pending_evidence(&j.conn)?);
        assert_eq!(j.active_operations()?,vec![op.clone()]);
        j.abandon_prepared(&op,&s,&json!({"before_dispatch":true}))?;
        assert!(!has_pending_evidence(&j.conn)?);assert!(j.active_operations()?.is_empty());
        j.conn.execute("DELETE FROM schema_versions WHERE module='transfer_intent'",[])?;
        assert!(has_pending_evidence(&j.conn).is_err());Ok(())
    }
    #[test]fn exact_known_unpublished_coalesces_only_terminal_rows()->Result<()>{
        let temp=tempfile::tempdir()?;let mut j=TransferIntentJournal::open(crate::open(temp.path())?,&"a".repeat(64))?;
        let s=json!({"source":"actual"});let p=json!({"unpublished":true});
        for i in 1..=64{let op=format!("{i:032x}");j.prepare(&op,"File",&"1".repeat(64),None,&s)?;j.arm(&op,&s)?;j.record_confirmed_unpublished(&op,&s,&p)?;}
        let count:i64=j.conn.query_row("SELECT count(*) FROM transfer_intent",[],|r|r.get(0))?;
        let summary:i64=j.conn.query_row("SELECT count FROM transfer_unpublished_summary",[],|r|r.get(0))?;
        assert_eq!((count,summary),(1,64));Ok(())
    }
}
