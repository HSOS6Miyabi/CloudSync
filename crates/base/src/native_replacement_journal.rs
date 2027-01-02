//! Common metadata-only native replacement journal. No file content is stored.
//! Caller owns exact scope, native proof, per-path synchronization and Index
//! projection. The same state.db remains authoritative across restarts.
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use serde::{Serialize,de::DeserializeOwned};

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(i64)]
pub enum Phase{
    Prepared=0,OldMoveArmed=1,OldQuarantined=2,NewMoveArmed=3,
    NewVerified=4,ArchiveArmed=5,Archived=6,Committed=7,Projected=8,
}
impl Phase{
    fn decode(v:i64)->Result<Self>{Ok(match v{
        0=>Self::Prepared,1=>Self::OldMoveArmed,2=>Self::OldQuarantined,3=>Self::NewMoveArmed,
        4=>Self::NewVerified,5=>Self::ArchiveArmed,6=>Self::Archived,7=>Self::Committed,
        8=>Self::Projected,_=>anyhow::bail!("invalid native replacement phase")})}
}
#[derive(Debug)] pub struct PendingReplacementOverlap;
impl std::fmt::Display for PendingReplacementOverlap{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("native replacement pending overlaps this action; retained")}}
impl std::error::Error for PendingReplacementOverlap{}
pub struct ReplacementJournal {conn:Connection,scope:String}
pub struct Record<T,R>{pub intent:T,pub phase:Phase,pub receipt:Option<R>,pub projection:Option<String>}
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
    pub fn open(mut conn:Connection,scope:&str)->Result<Self>{
        ensure!(known_hex(scope,64),"native replacement scope invalid");
        cloudsync_workspace_state::ensure_schema(&mut conn,"native_replacement",2,|tx|{
            tx.execute_batch("CREATE TABLE native_replacement_intent(
                scope TEXT NOT NULL,op TEXT NOT NULL,target TEXT NOT NULL,target_guard TEXT NOT NULL,
                raw BLOB NOT NULL CHECK(length(raw)<=1048576),b3 TEXT NOT NULL CHECK(length(b3)=64),
                phase INTEGER NOT NULL CHECK(phase BETWEEN -3 AND 8),
                receipt BLOB,receipt_b3 TEXT,projection TEXT,
                reserved BLOB,reserved_b3 TEXT,bound BLOB,bound_b3 TEXT,aborted BLOB,aborted_b3 TEXT,
                PRIMARY KEY(scope,op),
                CHECK((aborted IS NULL)=(aborted_b3 IS NULL)),CHECK((phase=-3)=(aborted IS NOT NULL)),
                CHECK(aborted IS NULL OR length(aborted)<=1048576),CHECK((reserved IS NULL)=(reserved_b3 IS NULL)),CHECK((bound IS NULL)=(bound_b3 IS NULL)),
                CHECK(reserved IS NULL OR length(reserved)<=1048576),CHECK(bound IS NULL OR length(bound)<=1048576),
                CHECK(phase>=0 OR reserved IS NOT NULL),CHECK(phase!=-2 OR bound IS NULL),CHECK(phase!=-1 OR bound IS NOT NULL),
                CHECK((receipt IS NULL)=(receipt_b3 IS NULL)),
                CHECK((phase>=7)=(receipt IS NOT NULL)),CHECK((phase=8)=(projection IS NOT NULL))
            ) WITHOUT ROWID;
            CREATE UNIQUE INDEX native_replacement_active_target ON native_replacement_intent(scope,target_guard) WHERE phase>=-2 AND phase<8;")?;Ok(())
        })?;
        Ok(Self{conn,scope:scope.to_owned()})
    }
    /// Existing-only scanner admission. No module/table creation and no
    /// attempt to adopt an unknown schema or damaged authority.
    pub fn open_existing_module(conn:Connection,scope:&str)->Result<Option<Self>>{
        ensure!(known_hex(scope,64),"native replacement scan scope invalid");
        let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module='native_replacement'",[],|r|r.get(0)).optional()?;
        let exists:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='native_replacement_intent')",[],|r|r.get(0))?;
        if version.is_none(){ensure!(!exists,"native replacement table without owner schema");return Ok(None)}
        ensure!(version==Some(2)&&exists,"native replacement scan schema unavailable");
        Ok(Some(Self{conn,scope:scope.into()}))
    }
    pub fn reserve<T:Serialize>(&mut self,op:&str,target:&str,intent:&T)->Result<()>{
        ensure!(identity(op)&&!target.is_empty()&&target.len()<=32768&&!target.contains('\0'),"native replacement operation/target invalid");
        // Caller supplies the canonical relative target under its owner root.
        // Case-insensitive active reservation is conservative for native NTFS.
        let raw=canonical(intent)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prior:Option<(String,Vec<u8>,String)>=tx.query_row(
            "SELECT target,raw,b3 FROM native_replacement_intent WHERE scope=?1 AND op=?2 AND phase>=0",params![self.scope,op],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        if let Some((saved_path,saved,saved_hash))=prior{
            ensure!(saved_path==target&&saved==raw&&saved_hash==hash,"native replacement operation reused");
        }else{
            tx.execute("INSERT INTO native_replacement_intent(scope,op,target,target_guard,raw,b3,phase) VALUES(?1,?2,?3,?4,?5,?6,0)",
                params![self.scope,op,target,target.to_lowercase(),raw,hash])?;
        }
        tx.commit()?;Ok(())
    }
    /// Check only overlapping relative paths in existing shared authority.
    /// Missing module is not a new journal; malformed/foreign schema holds.
    pub fn require_path_clear_existing(conn:&Connection,scope:&str,path:&str)->Result<()>{
        ensure!(known_hex(scope,64)&&!path.is_empty()&&!path.contains('\0'),"replacement path admission invalid");
        let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module='native_replacement'",[],|r|r.get(0)).optional()?;
        if version.is_none(){
            let unexpected:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='native_replacement_intent')",[],|r|r.get(0))?;
            ensure!(!unexpected,"native replacement schema authority unknown");return Ok(())
        }
        ensure!(version==Some(2),"native replacement schema version unavailable");
        let t=path.to_lowercase();
        let active:bool=conn.query_row("SELECT EXISTS(SELECT 1 FROM native_replacement_intent
            WHERE scope=?1 AND phase>=-2 AND phase<8 AND (target_guard=?2 COLLATE BINARY
              OR substr(target_guard,1,length(?2)+1)=?2||'/' COLLATE BINARY
              OR substr(?2,1,length(target_guard)+1)=target_guard||'/' COLLATE BINARY))",
            params![scope,t],|r|r.get(0))?;
        if active{return Err(PendingReplacementOverlap.into())}
        Ok(())
    }
    /// A generated leaf is not ownership. This lookup is only the first
    /// half of a physical provenance proof; caller must bind actual same
    /// parent/name/native file identity to a durable active operation.
    /// Bounded ordered active-owner census for quota accounting. Negative
    /// unbound/prepared phases are included; terminal projection is not.
    pub fn active_target_page(&self,after:&str)->Result<Vec<(String,String)>>{
        let mut stmt=self.conn.prepare("SELECT op,target FROM native_replacement_intent WHERE scope=?1 AND phase>=-2 AND phase<8 AND op>?2 COLLATE BINARY ORDER BY op COLLATE BINARY LIMIT 128")?;
        let rows=stmt.query_map(params![self.scope,after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
        let page=rows.collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(page.iter().all(|(op,target)|identity(op)&&!target.is_empty()),"replacement active census invalid");
        Ok(page)
    }
    pub fn lookup_active_target(&self,op:&str)->Result<Option<String>>{
        ensure!(identity(op),"native replacement operation identity invalid");
        Ok(self.conn.query_row("SELECT target FROM native_replacement_intent WHERE scope=?1 AND op=?2 AND phase>=-2 AND phase<8",
            params![self.scope,op],|r|r.get(0)).optional()?)
    }
    /// Write the exact owner-selected old generation, parent/ACL, physical
    /// candidate name and expected remote revision BEFORE CreateNew. A
    /// competing case alias shares the same active reservation index.
    pub fn reserve_name<N:Serialize>(&mut self,op:&str,target:&str,name:&N)->Result<()>{
        ensure!(identity(op)&&!target.is_empty()&&target.len()<=32768&&!target.contains('\0'),"native replacement reservation invalid");
        let raw=canonical(name)?;let b3=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // No implicit idempotence on an unknown interrupted CreateNew.
        tx.execute("INSERT INTO native_replacement_intent(scope,op,target,target_guard,raw,b3,phase,reserved,reserved_b3)
            VALUES(?1,?2,?3,?4,?5,?6,-2,?5,?6)",params![self.scope,op,target,target.to_lowercase(),raw,b3])?;
        tx.commit()?;Ok(())
    }
    /// Bind actual held physical candidate ID/ACL/parent after CreateNew and
    /// before the remote GET. Same-name different-generation cannot bind.
    pub fn bind_candidate<N:Serialize,C:Serialize>(&mut self,op:&str,target:&str,name:&N,candidate:&C)->Result<()>{
        let n=canonical(name)?;let nh=blake3::hash(&n).to_hex().to_string();
        let c=canonical(candidate)?;let ch=blake3::hash(&c).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=-1,bound=?4,bound_b3=?5
            WHERE scope=?1 AND op=?2 AND target=?3 COLLATE BINARY AND phase=-2 AND raw=?6 AND b3=?7 AND reserved=?6 AND reserved_b3=?7
            AND bound IS NULL AND receipt IS NULL",params![self.scope,op,target,c,ch,n,nh])?==1,"candidate bind CAS refused");
        tx.commit()?;Ok(())
    }
    /// The caller verifies exact actual held content and unchanged owner
    /// witnesses, and supplies the ordinary Prepared intent. Retain name
    /// and native reservation evidence byte-for-byte across all phases.
    pub fn seal_candidate<N:Serialize,C:Serialize,I:Serialize>(&mut self,op:&str,target:&str,name:&N,candidate:&C,intent:&I)->Result<()>{
        let n=canonical(name)?;let nh=blake3::hash(&n).to_hex().to_string();
        let c=canonical(candidate)?;let ch=blake3::hash(&c).to_hex().to_string();
        let i=canonical(intent)?;let ih=blake3::hash(&i).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=0,raw=?4,b3=?5
            WHERE scope=?1 AND op=?2 AND target=?3 COLLATE BINARY AND phase=-1 AND raw=?6 AND b3=?7 AND reserved=?6
            AND reserved_b3=?7 AND bound=?8 AND bound_b3=?9 AND receipt IS NULL",
            params![self.scope,op,target,i,ih,n,nh,c,ch])?==1,"candidate seal CAS refused");
        tx.commit()?;Ok(())
    }
    /// Release only an exact bound candidate after the live native owner
    /// positively disposed that same object before any publication dispatch.
    /// Caller supplies actual discard witness + readback of absent stage at
    /// bound parent. Unknown/missing witness cannot reach this API.
    pub fn abandon_bound_unpublished<N:Serialize,C:Serialize,A:Serialize>(&mut self,op:&str,target:&str,name:&N,candidate:&C,discard:&A)->Result<()>{
        let n=canonical(name)?;let nh=blake3::hash(&n).to_hex().to_string();
        let c=canonical(candidate)?;let ch=blake3::hash(&c).to_hex().to_string();
        let proof=canonical(discard)?;let ph=blake3::hash(&proof).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=-3,aborted=?4,aborted_b3=?5
            WHERE scope=?1 AND op=?2 AND target=?3 COLLATE BINARY AND phase=-1 AND raw=?6 AND b3=?7
            AND reserved=?6 AND reserved_b3=?7 AND bound=?8 AND bound_b3=?9 AND receipt IS NULL AND aborted IS NULL",
            params![self.scope,op,target,proof,ph,n,nh,c,ch])?==1,"unpublished candidate release CAS refused");
        tx.commit()?;Ok(())
    }
    /// Releases a sealed replacement whose first rename never happened. The
    /// caller has deleted its own candidate and proven that nothing was moved.
    pub fn withdraw_unmoved<T:Serialize,A:Serialize>(&mut self,op:&str,intent:&T,discard:&A)->Result<()>{
        let raw=canonical(intent)?;let b3=blake3::hash(&raw).to_hex().to_string();
        let proof=canonical(discard)?;let ph=blake3::hash(&proof).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=-3,aborted=?4,aborted_b3=?5
            WHERE scope=?1 AND op=?2 AND raw=?3 AND b3=?6 AND phase IN(0,1) AND receipt IS NULL AND aborted IS NULL",
            params![self.scope,op,raw,proof,ph,b3])?==1,"sealed replacement withdrawal CAS refused");
        tx.commit()?;Ok(())
    }
    /// Only a successful exact DB absence may start a fresh reservation.
    /// An existing operation with different target is evidence, never absent.
    pub fn operation_present(&self,op:&str,target:&str)->Result<bool>{
        ensure!(identity(op)&&!target.is_empty()&&!target.contains('\0'),"replacement operation lookup invalid");
        let old:Option<String>=self.conn.query_row(
            "SELECT target FROM native_replacement_intent WHERE scope=?1 AND op=?2",
            params![self.scope,op],|r|r.get(0)).optional()?;
        ensure!(old.as_deref().is_none_or(|p|p==target),"replacement operation target changed");
        Ok(old.is_some())
    }
    /// Read only, for actual native recovery decisions. Neither a name-only
    /// reservation nor a bound unsealed candidate authorizes publication,
    /// path cleanup, recreation, or release of the target reservation.
    pub fn inspect_candidate<N:DeserializeOwned+Serialize,C:DeserializeOwned+Serialize>(&self,op:&str,target:&str)
        ->Result<(N,Option<C>,i64)>{
        let (path,n,nh,c,ch,phase):(String,Vec<u8>,String,Option<Vec<u8>>,Option<String>,i64)=self.conn.query_row(
            "SELECT target,reserved,reserved_b3,bound,bound_b3,phase FROM native_replacement_intent WHERE scope=?1 AND op=?2",
            params![self.scope,op],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?;
        ensure!(path==target&&c.is_some()==ch.is_some()&&(-3..=8).contains(&phase)&&
            (phase==-2)==c.is_none(),"native candidate receipt inconsistent");
        Ok((decode(&n,&nh)?,c.zip(ch).map(|(b,h)|decode(&b,&h)).transpose()?,phase))
    }
    pub fn load<T:DeserializeOwned+Serialize,R:DeserializeOwned+Serialize>(&self,op:&str,target:&str)->Result<Record<T,R>>{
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
    pub fn advance<T:Serialize>(&mut self,op:&str,intent:&T,from:Phase,to:Phase)->Result<()>{
        ensure!((to as i64)==(from as i64)+1&&(to as i64)<=Phase::Archived as i64,"native replacement phase transition invalid");
        let raw=canonical(intent)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=?3 WHERE scope=?1 AND op=?2 AND phase=?4 AND raw=?5 AND b3=?6 AND receipt IS NULL",
            params![self.scope,op,to as i64,from as i64,raw,hash])?==1,"native replacement phase CAS refused");
        tx.commit()?;Ok(())
    }
    /// Caller already acquired actual same-generation B3/ACL/readback proof.
    /// This metadata receipt is durable before a derived Index projection.
    pub fn commit<T:Serialize,R:Serialize>(&mut self,op:&str,intent:&T,receipt:&R)->Result<()>{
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
    pub fn projected<R:Serialize>(&mut self,op:&str,receipt:&R,projection:&str)->Result<()>{
        ensure!(known_hex(projection,64),"native replacement projection proof invalid");
        let raw=canonical(receipt)?;let hash=blake3::hash(&raw).to_hex().to_string();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(tx.execute("UPDATE native_replacement_intent SET phase=8,projection=?3 WHERE scope=?1 AND op=?2 AND phase=7 AND receipt=?4 AND receipt_b3=?5",
            params![self.scope,op,projection,raw,hash])?==1,"native replacement projection CAS refused");
        tx.commit()?;Ok(())
    }
}

#[cfg(test)]
mod reserve_bind_seal_tests{
    use super::*;
    #[test]
    fn native_candidate_reservations_survive_restart_and_never_replay_unknown()->Result<()>{
        let dir=tempfile::tempdir()?;
        let scope="a".repeat(64);let op="b".repeat(64);let competitor="c".repeat(64);
        let name=serde_json::json!({"name":"upload-b","old":"physical-old","remote_version":7});
        let candidate=serde_json::json!({"native":"physical-new","acl":"private","parent":"native-parent"});
        let intent=serde_json::json!({"old":"physical-old","new":"physical-new","b3":"verified","size":1024});
        let open=||ReplacementJournal::open(cloudsync_workspace_state::open(dir.path())?,&scope);
        {
            let mut j=open()?;j.reserve_name(&op,"Folder/File",&name)?;
            assert!(j.reserve_name(&op,"Folder/File",&name).is_err());
            assert!(j.reserve_name(&competitor,"folder/file",&name).is_err());
            assert!(j.load::<serde_json::Value,serde_json::Value>(&op,"Folder/File").is_err());
        }
        {
            let mut j=open()?;let (n,c,phase)=j.inspect_candidate::<serde_json::Value,serde_json::Value>(&op,"Folder/File")?;
            assert_eq!((n,c,phase),(name.clone(),None,-2));
            assert!(j.seal_candidate(&op,"Folder/File",&name,&candidate,&intent).is_err());
            j.bind_candidate(&op,"Folder/File",&name,&candidate)?;
            assert!(j.bind_candidate(&op,"Folder/File",&name,&candidate).is_err());
        }
        {
            let mut j=open()?;let (n,c,phase)=j.inspect_candidate::<serde_json::Value,serde_json::Value>(&op,"Folder/File")?;
            assert_eq!((n,c,phase),(name.clone(),Some(candidate.clone()),-1));
            assert!(j.seal_candidate(&op,"Folder/File",&name,&serde_json::json!({"native":"other"}),&intent).is_err());
            j.seal_candidate(&op,"Folder/File",&name,&candidate,&intent)?;
            assert!(j.seal_candidate(&op,"Folder/File",&name,&candidate,&intent).is_err());
            let r=j.load::<serde_json::Value,serde_json::Value>(&op,"Folder/File")?;
            assert_eq!(r.phase,Phase::Prepared);assert_eq!(r.intent,intent);
            let (n,c,phase)=j.inspect_candidate::<serde_json::Value,serde_json::Value>(&op,"Folder/File")?;
            assert_eq!((n,c,phase),(name,Some(candidate),0));
            assert!(j.reserve(&competitor,"folder/file",&intent).is_err());
        }
        Ok(())
    }
}

#[cfg(test)]
mod known_unpublished_tests{
    use super::*;
    #[test]
    fn only_exact_bound_unpublished_discard_releases_target_not_unknown()->Result<()>{
        let dir=tempfile::tempdir()?;let scope="a".repeat(64);let op="b".repeat(64);let next="c".repeat(64);
        let n=serde_json::json!({"name":"reserved"});let c=serde_json::json!({"id":"native"});
        let a=serde_json::json!({"native":"native","discard":true});
        let mut j=ReplacementJournal::open(cloudsync_workspace_state::open(dir.path())?,&scope)?;
        j.reserve_name(&op,"A/File",&n)?;
        assert!(j.abandon_bound_unpublished(&op,"A/File",&n,&c,&a).is_err());
        j.bind_candidate(&op,"A/File",&n,&c)?;
        assert!(j.abandon_bound_unpublished(&op,"A/File",&n,&serde_json::json!({"id":"wrong"}),&a).is_err());
        assert!(j.reserve_name(&next,"a/file",&n).is_err());
        j.abandon_bound_unpublished(&op,"A/File",&n,&c,&a)?;
        assert!(j.abandon_bound_unpublished(&op,"A/File",&n,&c,&a).is_err());
        assert!(j.seal_candidate(&op,"A/File",&n,&c,&serde_json::json!({})).is_err());
        assert_eq!(j.inspect_candidate::<serde_json::Value,serde_json::Value>(&op,"A/File")?.2,-3);
        j.reserve_name(&next,"a/file",&n)?;Ok(())
    }
}
