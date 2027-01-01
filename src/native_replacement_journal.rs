//! Common metadata-only native replacement journal. No file content is stored.
//! Caller owns exact scope, native proof, per-path synchronization and Index
//! projection. The same state.db remains authoritative across restarts.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Serialize,de::DeserializeOwned};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i64)]
pub(crate) enum Phase{
    Prepared=0,OldMoveArmed=1,OldQuarantined=2,NewMoveArmed=3,
    NewVerified=4,ArchiveArmed=5,Archived=6,Committed=7,Projected=8,
}
impl Phase{
    fn decode(v:i64)->Result<Self>{Ok(match v{
        0=>Self::Prepared,1=>Self::OldMoveArmed,2=>Self::OldQuarantined,3=>Self::NewMoveArmed,
        4=>Self::NewVerified,5=>Self::ArchiveArmed,6=>Self::Archived,7=>Self::Committed,
        8=>Self::Projected,_=>anyhow::bail!("invalid native replacement phase")})}
}
pub(crate) struct ReplacementJournal {conn:Connection,scope:String}
pub(crate) struct Record<T,R>{pub intent:T,pub phase:Phase,pub receipt:Option<R>,pub projection:Option<String>}
const MAX_META:usize=1024*1024;
fn known_hex(s:&str,len:usize)->bool{s.len()==len&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
fn identity(s:&str)->bool{known_hex(s,32)||known_hex(s,64)}
fn canonical<T:Serialize>(v:&T)->Result<Vec<u8>>{
    let raw=serde_json::to_vec(v)?;ensure!(raw.len()<=MAX_META,"native replacement metadata bound");Ok(raw)
}
fn decode<T:DeserializeOwned+Serialize>(raw:&[u8],hash:&str)->Result<T>{
    ensure!(raw.len()<=MAX_META&&known_hex(hash,64)&&blake3::hash(raw).to_hex().as_str()==hash,
        "native replacement metadata digest differs");
    let value:T=serde_json::from_slice(raw)?;
    ensure!(canonical(&value)?==raw,"native replacement metadata not canonical");Ok(value)
}
impl ReplacementJournal{
    /// Use the existing application-scoped state.db connection, not a new
    /// per-feature DB or an unqualified alternate opener.
    pub(crate) fn open(mut conn:Connection,scope:&str)->Result<Self>{
        ensure!(known_hex(scope,64),"native replacement scope invalid");
        cloudsync_workspace_state::ensure_schema(&mut conn,"native_replacement",1,|tx|{
            tx.execute_batch("CREATE TABLE native_replacement_intent(
                scope TEXT NOT NULL,op TEXT NOT NULL,target TEXT NOT NULL,target_guard TEXT NOT NULL,
                raw BLOB NOT NULL CHECK(length(raw)<=1048576),b3 TEXT NOT NULL CHECK(length(b3)=64),
                phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 8),
                receipt BLOB,receipt_b3 TEXT,projection TEXT,
                PRIMARY KEY(scope,op),
                CHECK((receipt IS NULL)=(receipt_b3 IS NULL)),
                CHECK((phase>=7)=(receipt IS NOT NULL)),CHECK((phase=8)=(projection IS NOT NULL))
            ) WITHOUT ROWID;
            CREATE UNIQUE INDEX native_replacement_active_target ON native_replacement_intent(scope,target_guard) WHERE phase<8;")?;Ok(())
        })?;
        Ok(Self{conn,scope:scope.to_owned()})
    }
    pub(crate) fn reserve<T:Serialize>(&mut self,op:&str,target:&str,intent:&T)->Result<()>{
        ensure!(identity(op)&&!target.is_empty()&&target.len()<=32768&&!target.contains('\0'),"native replacement operation/target invalid");
        // Caller supplies the canonical relative target under its owner root.
        // Case-insensitive active reservation is conservative for native NTFS.
        let raw=canonical(intent)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior:Option<(String,Vec<u8>,String)>=tx.query_row(
            "SELECT target,raw,b3 FROM native_replacement_intent WHERE scope=?1 AND op=?2",params![self.scope,op],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((saved_path,saved,saved_hash))=prior{
            ensure!(saved_path==target&&saved==raw&&saved_hash==hash,"native replacement operation reused");
        }else{
            tx.execute("INSERT INTO native_replacement_intent VALUES(?1,?2,?3,?4,?5,?6,0,NULL,NULL,NULL)",
                params![self.scope,op,target,target.to_lowercase(),raw,hash])?;
        }
        tx.commit()?;Ok(())
    }
    pub(crate) fn load<T:DeserializeOwned+Serialize,R:DeserializeOwned+Serialize>(&self,op:&str,target:&str)->Result<Record<T,R>>{
        ensure!(identity(op),"native replacement op invalid");
        let (actual_target,raw,b3,phase,receipt,receipt_b3,projection):
            (String,Vec<u8>,String,i64,Option<Vec<u8>>,Option<String>,Option<String>)=self.conn.query_row(
            "SELECT target,raw,b3,phase,receipt,receipt_b3,projection FROM native_replacement_intent WHERE scope=?1 AND op=?2",
            params![self.scope,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
        ensure!(actual_target==target,"native replacement target differs");
        let phase=Phase::decode(phase)?;
        ensure!((phase as i64>=Phase::Committed as i64)==receipt.is_some()
            &&receipt.is_some()==receipt_b3.is_some()&&(phase==Phase::Projected)==projection.is_some()
            &&projection.as_ref().is_none_or(|v|known_hex(v,64)),
            "native replacement journal state inconsistent");
        let receipt=receipt.zip(receipt_b3).map(|(b,h)|decode(&b,&h)).transpose()?;
        Ok(Record{intent:decode(&raw,&b3)?,phase,receipt,projection})
    }
    pub(crate) fn advance<T:Serialize>(&mut self,op:&str,intent:&T,from:Phase,to:Phase)->Result<()>{
        ensure!((to as i64)==(from as i64)+1&&(to as i64)<=Phase::Archived as i64,"native replacement phase transition invalid");
        let raw=canonical(intent)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=?3 WHERE scope=?1 AND op=?2 AND phase=?4 AND raw=?5 AND b3=?6 AND receipt IS NULL",
            params![self.scope,op,to as i64,from as i64,raw,hash])?==1,"native replacement phase CAS refused");
        tx.commit()?;Ok(())
    }
    /// Caller already acquired actual same-generation B3/ACL/readback proof.
    /// This metadata receipt is durable before a derived Index projection.
    pub(crate) fn commit<T:Serialize,R:Serialize>(&mut self,op:&str,intent:&T,receipt:&R)->Result<()>{
        let raw=canonical(intent)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let receipt=canonical(receipt)?;let receipt_b3=blake3::hash(&receipt).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=7,receipt=?3,receipt_b3=?4 WHERE scope=?1 AND op=?2 AND phase=6 AND raw=?5 AND b3=?6 AND receipt IS NULL",
            params![self.scope,op,receipt,receipt_b3,raw,hash])?==1,"native replacement receipt CAS refused");
        tx.commit()?;Ok(())
    }
    /// No phase may release the target reservation before the owner verifies
    /// the actual derived Index projection/receipt. Caller supplies its exact
    /// already verified digest, never a guessed revision or generated ack.
    pub(crate) fn projected<R:Serialize>(&mut self,op:&str,receipt:&R,projection:&str)->Result<()>{
        ensure!(known_hex(projection,64),"native replacement projection proof invalid");
        let raw=canonical(receipt)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=8,projection=?3 WHERE scope=?1 AND op=?2 AND phase=7 AND receipt=?4 AND receipt_b3=?5",
            params![self.scope,op,projection,raw,hash])?==1,"native replacement projection CAS refused");
        tx.commit()?;Ok(())
    }
}
