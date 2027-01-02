use super::{inspect_block_journal_scope,BlockPublication,ordinary_direct_source}; use cloudsync_workspace_state::allocation_retry as retry;
use anyhow::{bail,ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,TransactionBehavior};
use cloudsync_workspace_state::LocalExcludedScope;
use serde_json::{json,Value};
use std::{fs,io::Read,path::{Path,PathBuf}};

const MODULE:&str="wps_block_journal";
const VERSION:i64=1;
const MAX_RECEIPT:usize=16*1024*1024;
const MAX_MIGRATION_FILES:usize=4096;
const MAX_MIGRATION_BYTES:u64=128*1024*1024;
const MAX_TARGETS:i64=4096;
const MAX_STATE_RECEIPT_BYTES:i64=128*1024*1024;
// Short transactions only. Any unresolved receipt, even if its target
// differs in wire hash (e.g. fresh crypt nonce), retains the target slot.
const SCHEMA:&str=r#"
CREATE TABLE wps_block_target(
 id INTEGER PRIMARY KEY,group_id INTEGER NOT NULL CHECK(group_id>0),parent_id INTEGER NOT NULL CHECK(parent_id>=0),
 exact_name TEXT NOT NULL,collision_name TEXT NOT NULL,UNIQUE(group_id,parent_id,collision_name)
);
CREATE TABLE wps_block_attempt(
 id TEXT PRIMARY KEY,target_id INTEGER NOT NULL REFERENCES wps_block_target(id),
 name TEXT NOT NULL,wire_size INTEGER NOT NULL,wire_sha1 TEXT NOT NULL,wire_b3 TEXT NOT NULL,logical_b3 TEXT,
 phase TEXT NOT NULL DEFAULT 'reserved',
 disposition TEXT NOT NULL CHECK(disposition IN ('active','positive_unsettled','known_unpublished','settled')),
 next_seq INTEGER NOT NULL DEFAULT 0,event_bytes INTEGER NOT NULL DEFAULT 0,
 created_at INTEGER NOT NULL DEFAULT(unixepoch()),updated_at INTEGER NOT NULL DEFAULT(unixepoch()),
 response_id INTEGER,response_version INTEGER,
 CHECK(wire_size>=0 AND next_seq>=0 AND next_seq<=30007 AND event_bytes>=0 AND event_bytes<=16777216),
 CHECK((response_id IS NULL AND response_version IS NULL) OR (response_id>0 AND response_version>0))
);
CREATE UNIQUE INDEX wps_block_active_target ON wps_block_attempt(target_id) WHERE disposition IN ('active','positive_unsettled');
CREATE TABLE wps_block_event(
 attempt_id TEXT NOT NULL REFERENCES wps_block_attempt(id) ON DELETE CASCADE,
 seq INTEGER NOT NULL CHECK(seq>=0 AND seq<=30006),phase TEXT NOT NULL,
 record BLOB NOT NULL CHECK(length(record)>0 AND length(record)<=65536),
 PRIMARY KEY(attempt_id,seq)
) WITHOUT ROWID;
CREATE TRIGGER wps_block_event_budget BEFORE INSERT ON wps_block_event BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM wps_block_attempt WHERE id=NEW.attempt_id AND disposition='active' AND next_seq=NEW.seq
 AND event_bytes+length(NEW.record)<=16777216) THEN RAISE(ABORT,'WPS block event budget/state') END;
END;
CREATE TRIGGER wps_block_event_counter AFTER INSERT ON wps_block_event BEGIN
 UPDATE wps_block_attempt SET next_seq=next_seq+1,event_bytes=event_bytes+length(NEW.record),phase=NEW.phase,updated_at=unixepoch() WHERE id=NEW.attempt_id;
END;
CREATE TRIGGER wps_block_no_unpublished_after_arm BEFORE UPDATE OF disposition ON wps_block_attempt WHEN NEW.disposition='known_unpublished' BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM wps_block_event WHERE attempt_id=OLD.id AND phase IN ('commit-armed','commit-response-seen','commit-identity-observed'))
 OR OLD.disposition!='active' THEN RAISE(ABORT,'WPS commit evidence cannot be unpublished') END;
END;
CREATE TRIGGER wps_block_no_drop_unknown BEFORE DELETE ON wps_block_attempt WHEN OLD.disposition NOT IN ('known_unpublished','settled') BEGIN
 SELECT RAISE(ABORT,'WPS active block evidence must survive');
END;
CREATE TABLE wps_block_summary(
 target_id INTEGER PRIMARY KEY REFERENCES wps_block_target(id),unpublished_count INTEGER NOT NULL,
 last_attempt TEXT NOT NULL,last_phase TEXT NOT NULL,last_receipt_b3 TEXT NOT NULL,last_at INTEGER NOT NULL
);
CREATE TABLE wps_block_legacy_receipt(
 leaf TEXT PRIMARY KEY,source_size INTEGER NOT NULL,source_b3 TEXT,
 source_creation_ns INTEGER,target_id INTEGER REFERENCES wps_block_target(id),
 namespace TEXT NOT NULL CHECK(namespace IN ('sha256','b3','unknown')),
 publication TEXT NOT NULL CHECK(publication IN ('before_commit','commit_attempted','positive','unknown')),
 raw_record BLOB,response_id INTEGER,response_version INTEGER,host_retired_rev TEXT UNIQUE,
 CHECK(source_size>=0),CHECK(raw_record IS NULL OR length(raw_record)<=16777216)
);
CREATE TABLE wps_block_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
"#;

#[derive(Clone,Debug)]
pub(super) struct Scope{
    pub group:i64,pub parent:i64,pub name:String,pub size:u64,pub sha1:String,pub wire_b3:String,
}
impl Scope{
    fn json(&self)->Value{json!({"group_id":self.group,"parent_id":self.parent,"name":self.name,"size":self.size,"sha1":self.sha1,"blake3":self.wire_b3})}
}
#[derive(Clone,Debug)]
struct LegacyScope{group:i64,parent:i64,name:String,scope:Value,namespace:&'static str}
fn hex_exact(s:&str,len:usize)->bool{s.len()==len&&s.bytes().all(|b|b.is_ascii_hexdigit())}
fn parse_legacy_scope(leaf:&str,bytes:&[u8])->Result<LegacyScope>{
    let first=bytes.split_inclusive(|&b|b==b'\n').next().context("WPS legacy first record absent")?;
    ensure!(first.len()<=65536&&first.ends_with(b"\n"),"WPS legacy first record incomplete");
    let row:Value=serde_json::from_slice(first)?;
    let scope=row["scope"].as_object().context("WPS legacy scope absent")?;
    ensure!(scope.len()==6&&row["schema"]==2&&row["phase"]=="create-armed"&&row["sequence"]==0,"WPS legacy scope schema unknown");
    let group=scope.get("group_id").and_then(Value::as_i64).filter(|x|*x>0).context("WPS legacy group")?;
    let parent=scope.get("parent_id").and_then(Value::as_i64).filter(|x|*x>=0).context("WPS legacy parent")?;
    let name=scope.get("name").and_then(Value::as_str).filter(|x|!x.is_empty()&&x.len()<=4096).context("WPS legacy name")?.to_owned();
    let size=scope.get("size").and_then(Value::as_u64).filter(|x|*x<=i64::MAX as u64).context("WPS legacy extent")?;
    let sha1=scope.get("sha1").and_then(Value::as_str).filter(|x|hex_exact(x,40)).context("WPS legacy SHA1")?;
    let (namespace,digest,prefix)=match (scope.get("sha256"),scope.get("blake3")){
        (Some(v),None)=>("sha256",v.as_str().filter(|x|hex_exact(x,64)).context("WPS legacy SHA256")?,"wps-block-session-"),
        (None,Some(v))=>("b3",v.as_str().filter(|x|hex_exact(x,64)).context("WPS previous BLAKE3")?,"wps-block-session-b3-"),
        _=>bail!("WPS legacy digest namespace ambiguous"),
    };
    let key=blake3::hash(&serde_json::to_vec(&json!([group,parent,name,size,sha1,digest]))?).to_hex().to_string();
    let base=format!("{prefix}{key}");
    ensure!(leaf==format!("{base}.json")||leaf.strip_prefix(&format!("{base}.unpublished-")).and_then(|v|v.strip_suffix(".json")).is_some_and(|v|hex_exact(v,32)),
        "WPS legacy receipt filename scope differs");
    Ok(LegacyScope{group,parent,name,scope:Value::Object(scope.clone()),namespace})
}
fn get_target(c:&Connection,group:i64,parent:i64,name:&str)->Result<i64>{
    let folded=name.to_lowercase();
    if let Some(id)=c.query_row("SELECT id FROM wps_block_target WHERE group_id=?1 AND parent_id=?2 AND collision_name=?3",params![group,parent,folded],|r|r.get(0)).optional()?{
        return Ok(id)
    }
    let count:i64=c.query_row("SELECT COUNT(*) FROM wps_block_target",[],|r|r.get(0))?;
    ensure!(count<MAX_TARGETS,"WPS block journal target budget exhausted; existing receipts retained");
    c.execute("INSERT INTO wps_block_target(group_id,parent_id,exact_name,collision_name) VALUES(?1,?2,?3,?4)",params![group,parent,name,folded])?;
    Ok(c.last_insert_rowid())
}
fn legacy_names(state:&Path)->Result<Vec<(String,PathBuf)>>{
    let mut out=Vec::new();
    for item in fs::read_dir(state)?{
        let item=item?;
        let leaf=item.file_name();
        let Some(leaf)=leaf.to_str()else{continue};
        if !(leaf.starts_with("wps-block-session-")&&leaf.ends_with(".json")||leaf=="wps-block-cache.json"){continue}
        ensure!(out.len()<MAX_MIGRATION_FILES,"WPS legacy receipt count exceeds migration bound; files retained");
        out.push((leaf.to_owned(),item.path()));
    }
    out.sort_by(|a,b|a.0.cmp(&b.0));
    Ok(out)
}
const ANCHOR_MODULE:&str="wps_block_legacy_anchor";
fn init_legacy_anchor(c:&mut Connection)->Result<()>{
    cloudsync_workspace_state::ensure_schema(c,ANCHOR_MODULE,1,|tx|{
        tx.execute_batch(r#"
CREATE TABLE wps_block_legacy_anchor(
 leaf TEXT PRIMARY KEY REFERENCES wps_block_legacy_receipt(leaf),
 directory_id TEXT NOT NULL,file_id TEXT NOT NULL,size INTEGER NOT NULL,
 created_ns INTEGER,modified_ns INTEGER NOT NULL,native_change INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE wps_block_legacy_hold(reason TEXT PRIMARY KEY,observed_at INTEGER NOT NULL,raw_changed INTEGER) WITHOUT ROWID;
"#)?;
        Ok(())
    })
}
fn store_anchor(c:&Connection,leaf:&str,a:&cloudsync_workspace_state::WpsLegacyArtifactAnchor)->Result<()>{
    c.execute("INSERT INTO wps_block_legacy_anchor VALUES(?1,?2,?3,?4,?5,?6,?7)",params![leaf,a.directory_id,a.file_id,a.size,a.created_ns,a.modified_ns,a.native_change])?;
    Ok(())
}
fn read_anchor(c:&Connection,leaf:&str)->Result<Option<cloudsync_workspace_state::WpsLegacyArtifactAnchor>>{
    Ok(c.query_row("SELECT directory_id,file_id,size,created_ns,modified_ns,native_change FROM wps_block_legacy_anchor WHERE leaf=?1",[leaf],|r|Ok(cloudsync_workspace_state::WpsLegacyArtifactAnchor{directory_id:r.get(0)?,file_id:r.get(1)?,size:r.get(2)?,created_ns:r.get(3)?,modified_ns:r.get(4)?,native_change:r.get(5)?})).optional()?)
}
fn latch_hold<T>(tx:rusqlite::Transaction<'_>,reason:&str,raw_changed:Option<bool>)->Result<T>{
    tx.execute("INSERT OR IGNORE INTO wps_block_legacy_hold VALUES(?1,unixepoch(),?2)",params![reason,raw_changed])?;
    tx.commit()?;
    bail!("WPS legacy receipt authority changed; permanent reconciliation HOLD")
}
// Import and bind exact source bytes once; after marker only validated anchor
// checks occur. Added/replaced/modified legacy evidence is never a replay grant.
fn check_existing_legacy_anchors<'a>(tx:rusqlite::Transaction<'a>,state:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<rusqlite::Transaction<'a>>{
    let marker:Option<String>=tx.query_row("SELECT value FROM wps_block_meta WHERE key='legacy_import_v1'",[],|r|r.get(0)).optional()?;
    ensure!(marker.as_deref()==Some("done"),"WPS legacy authority marker unavailable");
    let latched:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_legacy_hold)",[],|r|r.get(0))?;
    ensure!(!latched,"WPS legacy receipt authority changed; permanent reconciliation HOLD");
        for (leaf,_) in legacy_names(state)?{
            let imported:Option<(u64,Option<String>,Option<i64>)>=tx.query_row("SELECT source_size,source_b3,source_creation_ns FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
            let Some((original_size,original_b3,original_created))=imported else{return latch_hold(tx,"new_legacy_leaf",None)};
            if !cloudsync_workspace_state::wps_legacy_artifact_name(&leaf){return latch_hold(tx,"unqualified_legacy_leaf",None)}
            let actual=cloudsync_workspace_state::observe_wps_legacy_artifact(state,scope,&leaf)?;
            if let Some(bound)=read_anchor(&tx,&leaf)?{
                if actual!=bound{
                    // Independent full read on a verified metadata discrepancy.
                    // Equal bytes do not authorize another physical generation.
                    let changed=cloudsync_workspace_state::read_wps_legacy_artifact(state,scope,&leaf,MAX_RECEIPT as u64).ok()
                        .and_then(|x|original_b3.as_deref().map(|old|blake3::hash(&x.raw).to_hex().as_str()!=old));
                    return latch_hold(tx,"legacy_anchor_changed",changed)
                }
            }else{
                // An older state.db had exact imported raw but no native anchor.
                // One-time upgrade may bind only the identical existing bytes;
                // it never replaces the original DB evidence.
                let original_raw:Option<Vec<u8>>=tx.query_row("SELECT raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|r.get(0))?;
                let observed=cloudsync_workspace_state::read_wps_legacy_artifact(state,scope,&leaf,MAX_RECEIPT as u64)?;
                let matches=observed.anchor==actual&&observed.anchor.size==original_size&&observed.anchor.created_ns==original_created
                    &&original_b3.as_deref()==Some(blake3::hash(&observed.raw).to_hex().as_str())
                    &&original_raw.as_deref()==Some(observed.raw.as_slice());
                if !matches{return latch_hold(tx,"legacy_anchor_upgrade_unproved",None)}
                store_anchor(&tx,&leaf,&observed.anchor)?;
            }
        }
    Ok(tx)
}
fn import_legacy_once(c:&mut Connection,state:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<()>{
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let latched:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_legacy_hold)",[],|r|r.get(0))?;
    ensure!(!latched,"WPS legacy receipt authority changed; permanent reconciliation HOLD");
    let done:Option<String>=tx.query_row("SELECT value FROM wps_block_meta WHERE key='legacy_import_v1'",[],|r|r.get(0)).optional()?;
    if let Some(v)=done{
        ensure!(v=="done","WPS legacy migration marker unknown");
        let tx=check_existing_legacy_anchors(tx,state,scope)?;
        tx.commit()?;return Ok(())
    }
    let mut total=0u64;
    let names=legacy_names(state)?;
    if names.iter().any(|(leaf,_)|!cloudsync_workspace_state::wps_legacy_artifact_name(leaf)){return latch_hold(tx,"unqualified_legacy_leaf",None)}
    for (leaf,_) in names{
        let observed=cloudsync_workspace_state::read_wps_legacy_artifact(state,scope,&leaf,MAX_RECEIPT as u64)?;
        let len=observed.anchor.size;total=total.checked_add(len).context("WPS legacy migration overflow")?;
        ensure!(total<=MAX_MIGRATION_BYTES,"WPS legacy migration byte budget exceeded; old receipts retained");
        let created_ns=observed.anchor.created_ns;
        let raw=observed.raw;
        let hash=blake3::hash(&raw).to_hex().to_string();
        let qualified=parse_legacy_scope(&leaf,&raw).ok();
        let (target,namespace,publication,response_id,response_version)=if let Some(scope)=qualified{
            let target=get_target(&tx,scope.group,scope.parent,&scope.name)?;
            match inspect_block_journal_scope(&raw,&scope.scope){
                Ok(BlockPublication::BeforeCommit)=>(Some(target),scope.namespace,"before_commit",None,None),
                Ok(BlockPublication::CommitAttempted)=>(Some(target),scope.namespace,"commit_attempted",None,None),
                Ok(BlockPublication::ResponseIdentity(id,ver))=>(Some(target),scope.namespace,"positive",Some(id),Some(ver)),
                Err(_)=>(Some(target),scope.namespace,"unknown",None,None),
            }
        }else{(None,"unknown","unknown",None,None)};
        tx.execute("INSERT INTO wps_block_legacy_receipt(leaf,source_size,source_b3,source_creation_ns,target_id,namespace,publication,raw_record,response_id,response_version) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![leaf,len,hash,created_ns,target,namespace,publication,raw,response_id,response_version])?;
        store_anchor(&tx,&leaf,&observed.anchor)?;
    }
    tx.execute("INSERT INTO wps_block_meta VALUES('legacy_import_v1','done')",[])?;
    tx.commit()?;Ok(())
}
fn open(state:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<Connection>{
    let c=match scope{Some(scope)=>cloudsync_workspace_state::open_scoped(state,scope)?,None=>cloudsync_workspace_state::open(state)?};
    open_initialized(c,state,scope)
}
fn open_existing(state:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<Connection>{
    let c=match scope{Some(scope)=>cloudsync_workspace_state::open_existing_scoped(state,scope)?,None=>cloudsync_workspace_state::open_existing(state)?};
    open_initialized(c,state,scope)
}
fn open_initialized(mut c:Connection,state:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<Connection>{
    cloudsync_workspace_state::ensure_schema(&mut c,MODULE,VERSION,|tx|{
        tx.execute_batch(SCHEMA)?;Ok(())
    })?;
    retry::init(&mut c)?; init_legacy_anchor(&mut c)?; import_legacy_once(&mut c,state,scope)?;
    Ok(c)
}
fn target_is_blocked(c:&Connection,group:i64,parent:i64,name:&str)->Result<bool>{
    let global:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_legacy_receipt WHERE target_id IS NULL AND publication='unknown')",[],|r|r.get(0))?;
    if global{return Ok(true)}
    let t:Option<i64>=c.query_row("SELECT id FROM wps_block_target WHERE group_id=?1 AND parent_id=?2 AND collision_name=?3",params![group,parent,name.to_lowercase()],|r|r.get(0)).optional()?;
    let Some(t)=t else{return Ok(false)};
    let blocked:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_attempt WHERE target_id=?1 AND disposition IN ('active','positive_unsettled')) OR EXISTS(SELECT 1 FROM wps_block_legacy_receipt WHERE target_id=?1 AND publication!='before_commit')",[t],|r|r.get(0))?;
    Ok(blocked)
}
/// Before any ordinary mutation, including a changed-digest direct write.
/// No new state.db is necessary before the first block/legacy evidence.
pub(super) fn require_clear_target(state:&Path,scope:Option<&LocalExcludedScope<'_>>,group:i64,parent:i64,name:&str)->Result<()>{
    if !state.try_exists()?{ensure!(scope.is_none(),"WPS owned scoped state directory unavailable");return Ok(())}
    let c=if cloudsync_workspace_state::existing_authority_present_scoped(state,scope)?{
        open_existing(state,scope)?
    }else if legacy_names(state)?.is_empty(){return Ok(())}
    else{open(state,scope)?}; // explicit first legacy migration only
    ensure!(!target_is_blocked(&c,group,parent,name)?,"WPS previous block publication requires explicit reconciliation");
    Ok(())
}
fn retry_target(group:i64,parent:i64,name:&str)->String{format!("{group}:{parent}:{}",name.to_lowercase())}
fn utc_now()->Result<i64>{Ok(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs().try_into()?)}
pub(super) struct Receipt{c:Connection,state:PathBuf,id:String,scope:Scope,logical_len:Option<u64>,test_now:Option<i64>}
impl Receipt{
    pub(super) fn reserve(state:&Path,owner:Option<&LocalExcludedScope<'_>>,scope:Scope,logical:Option<(&str,u64)>)->Result<Self>{Self::reserve_at(state,owner,scope,logical,None)}
    fn reserve_at(state:&Path,owner:Option<&LocalExcludedScope<'_>>,scope:Scope,logical:Option<(&str,u64)>,test_now:Option<i64>)->Result<Self>{
        ensure!(scope.group>0&&scope.parent>=0&&!scope.name.is_empty()&&scope.size<=i64::MAX as u64&&hex_exact(&scope.sha1,40)&&hex_exact(&scope.wire_b3,64),"WPS block scope invalid");
        let mut c=open(state,owner)?;
        let id=uuid::Uuid::new_v4().simple().to_string();
        let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(!target_is_blocked(&tx,scope.group,scope.parent,&scope.name)?,"WPS previous block publication requires explicit reconciliation");
        let used:i64=tx.query_row("SELECT COALESCE((SELECT SUM(event_bytes) FROM wps_block_attempt),0)+COALESCE((SELECT SUM(length(raw_record)) FROM wps_block_legacy_receipt),0)",[],|r|r.get(0))?;
        ensure!(used<MAX_STATE_RECEIPT_BYTES,"WPS durable receipt budget exhausted; unknown evidence retained");
        retry::check(&tx,"wps",&retry_target(scope.group,scope.parent,&scope.name),test_now.map_or_else(utc_now,Ok)?)?;
        let target=get_target(&tx,scope.group,scope.parent,&scope.name)?;
        tx.execute("INSERT INTO wps_block_attempt(id,target_id,name,wire_size,wire_sha1,wire_b3,logical_b3,disposition) VALUES(?1,?2,?3,?4,?5,?6,?7,'active')",
            params![id,target,scope.name,scope.size,scope.sha1,scope.wire_b3,logical.map(|(b3,_)|b3)])?;
        tx.commit()?;
        Ok(Self{c,state:state.to_owned(),id,scope,logical_len:logical.map(|(_,len)|len),test_now})
    }
    pub(super) fn id(&self)->&str{&self.id}
    pub(super) fn append_synced(&mut self,record:&[u8])->Result<()>{self.append_synced_scoped(None,record)}
    pub(super) fn append_synced_scoped(&mut self,owner:Option<&LocalExcludedScope<'_>>,record:&[u8])->Result<()>{
        ensure!(!record.is_empty()&&record.len()<=65536&&record.last()==Some(&b'\n'),"WPS block record invalid");
        let row:Value=serde_json::from_slice(record)?;
        let seq=row["sequence"].as_u64().context("WPS block record sequence absent")?;
        let phase=row["phase"].as_str().context("WPS block record phase absent")?;
        let tx=self.c.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Detect any stale legacy writer while holding the same transaction that
        // authorizes this new remote allocation or final namespace commit.
        let tx=if matches!(phase,"create-armed"|"commit-armed"){check_existing_legacy_anchors(tx,&self.state,owner)?}else{tx};
        let (expected,last):(u64,String)=tx.query_row("SELECT next_seq,phase FROM wps_block_attempt WHERE id=?1 AND disposition='active'",[&self.id],|r|Ok((r.get(0)?,r.get(1)?)))?;
        ensure!(expected==seq,"WPS block sequence differs");
        let used:i64=tx.query_row("SELECT COALESCE((SELECT SUM(event_bytes) FROM wps_block_attempt),0)+COALESCE((SELECT SUM(length(raw_record)) FROM wps_block_legacy_receipt),0)",[],|r|r.get(0))?;
        ensure!(used.checked_add(record.len() as i64).is_some_and(|v|v<=MAX_STATE_RECEIPT_BYTES),"WPS durable receipt budget exhausted; unknown evidence retained");

        ensure!(matches!((last.as_str(),phase),("reserved","create-armed")|("create-armed","created")|
            ("created"|"part-observed","part-ticket-armed"|"parts-armed")|("part-ticket-armed","part-send-armed")|
            ("part-send-armed"|"parts-armed"|"part-observed","part-observed")|("part-observed","merge-ticket-armed")|
            ("merge-ticket-armed","merge-send-armed")|("merge-send-armed","commit-armed")|("commit-armed","commit-response-seen")|
            ("commit-response-seen","commit-identity-observed")),"WPS block journal phase differs");
        // Before actual namespace commit, prove the strict complete record
        // stream, not merely an asserted phase or a mutable path.
        if matches!(phase,"commit-armed"|"commit-identity-observed"){
            let mut raw=read_records(&tx,&self.id)?;
            ensure!(raw.len().checked_add(record.len()).is_some_and(|n|n<=MAX_RECEIPT),"WPS block journal budget exhausted");
            raw.extend_from_slice(record);
            let p=inspect_block_journal_scope(&raw,&self.scope.json())?;
            ensure!(matches!((phase,p),("commit-armed",BlockPublication::CommitAttempted)|("commit-identity-observed",BlockPublication::ResponseIdentity(_, _))),"WPS block publication proof differs");
        }
        if phase=="create-armed"{
            let logical:Option<String>=tx.query_row("SELECT logical_b3 FROM wps_block_attempt WHERE id=?1",[&self.id],|r|r.get(0))?;
            retry::arm(&tx,"wps",&retry_target(self.scope.group,self.scope.parent,&self.scope.name),&self.id,logical.as_deref().zip(self.logical_len),self.test_now.map_or_else(utc_now,Ok)?)?;
        }
        tx.execute("INSERT INTO wps_block_event VALUES(?1,?2,?3,?4)",params![self.id,seq,phase,record])?;
        if phase=="commit-identity-observed"{
            let id=row["file_id"].as_i64().filter(|v|*v>0).context("WPS block response id absent")?;
            let ver=row["version"].as_i64().filter(|v|*v>0).context("WPS block response version absent")?;
            ensure!(tx.execute("UPDATE wps_block_attempt SET disposition='positive_unsettled',response_id=?1,response_version=?2 WHERE id=?3 AND disposition='active'",params![id,ver,self.id])?==1,"WPS block positive receipt lost");
        }
        tx.commit()?;
        Ok(())
    }
}
fn read_records(c:&Connection,id:&str)->Result<Vec<u8>>{
    let mut raw=Vec::new();let mut q=c.prepare("SELECT record FROM wps_block_event WHERE attempt_id=?1 ORDER BY seq")?;
    for record in q.query_map([id],|r|r.get::<_,Vec<u8>>(0))?{
        let record=record?;
        ensure!(raw.len().checked_add(record.len()).is_some_and(|n|n<=MAX_RECEIPT),"WPS block receipt exceeds bound");
        raw.extend_from_slice(&record);
    }
    Ok(raw)
}
/// Only the running SDK attempt can call this on a known stopped-before-file-commit
/// path. After a crash, an unexplained active attempt is not auto-retired.
pub(super) fn retire_unpublished(state:&Path,scope:Option<&LocalExcludedScope<'_>>,id:&str)->Result<()>{retire_unpublished_at(state,scope,id,None)}
fn retire_unpublished_at(state:&Path,owner:Option<&LocalExcludedScope<'_>>,id:&str,test_now:Option<i64>)->Result<()>{
    let mut c=open(state,owner)?;
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (t,group,parent,name,size,sha1,b3,phase):(i64,i64,i64,String,u64,String,String,String)=tx.query_row(
        "SELECT a.target_id,t.group_id,t.parent_id,a.name,a.wire_size,a.wire_sha1,a.wire_b3,a.phase FROM wps_block_attempt a JOIN wps_block_target t ON t.id=a.target_id WHERE a.id=?1 AND a.disposition='active'",
        [id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?)))?;
    let scope=Scope{group,parent,name,size,sha1,wire_b3:b3};
    let raw=read_records(&tx,id)?;
    // Own current in-process reservation stopped before its durable arm.
    // No budget row or network authorization exists; not a remote failure.
    if phase=="reserved"&&raw.is_empty(){
        let target=retry_target(group,parent,&scope.name);
        let charged:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM allocation_retry_attempt WHERE provider=?1 AND target=?2 AND attempt=?3)",params!["wps",target,id],|r|r.get(0))?;
        ensure!(!charged,"unstarted WPS reservation unexpectedly charged");
        ensure!(tx.execute("UPDATE wps_block_attempt SET disposition='known_unpublished' WHERE id=?1 AND disposition='active' AND phase='reserved' AND next_seq=0 AND event_bytes=0",[id])?==1,"unstarted WPS reservation changed");
        tx.execute("DELETE FROM wps_block_attempt WHERE id=?1 AND disposition='known_unpublished'",[id])?;
        tx.commit()?;
        return Ok(())
    }
    ensure!(inspect_block_journal_scope(&raw,&scope.json())?==BlockPublication::BeforeCommit,"WPS block publication uncertain");
    retry::known_failed(&tx,"wps",&retry_target(group,parent,&scope.name),id,test_now.map_or_else(utc_now,Ok)?)?;
    let hash=blake3::hash(&raw).to_hex().to_string();
    ensure!(tx.execute("UPDATE wps_block_attempt SET disposition='known_unpublished',updated_at=unixepoch() WHERE id=?1 AND disposition='active'",[id])?==1,"WPS block attempt changed");
    tx.execute("INSERT INTO wps_block_summary VALUES(?1,1,?2,?3,?4,unixepoch()) ON CONFLICT(target_id) DO UPDATE SET unpublished_count=unpublished_count+1,last_attempt=excluded.last_attempt,last_phase=excluded.last_phase,last_receipt_b3=excluded.last_receipt_b3,last_at=excluded.last_at",
        params![t,id,phase,hash])?;
    // Last full stopped attempt plus bounded aggregate, never raw random files.
    tx.execute("DELETE FROM wps_block_attempt WHERE target_id=?1 AND disposition='known_unpublished' AND id!=?2",params![t,id])?;
    tx.commit()?;
    Ok(())
}
/// Called only after exact original positive provider identity and remote
/// evidence have settled. Direct uploads without a block receipt are no-op.
pub(super) fn settle(state:&Path,scope:Option<&LocalExcludedScope<'_>>,group:i64,parent:i64,name:&str,size:u64,sha1:&str,file_id:i64,version:i64)->Result<()>{
    if !cloudsync_workspace_state::existing_authority_present_scoped(state,scope)?{return Ok(())}
    let mut c=open_existing(state,scope)?;
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let ids:Vec<String>={
        let mut q=tx.prepare("SELECT a.id FROM wps_block_attempt a JOIN wps_block_target t ON t.id=a.target_id WHERE t.group_id=?1 AND t.parent_id=?2 AND a.name=?3 AND a.wire_size=?4 AND a.wire_sha1=?5 AND a.response_id=?6 AND a.response_version=?7 AND a.disposition='positive_unsettled'")?;
        let rows=q.query_map(params![group,parent,name,size,sha1,file_id,version],|r|r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    ensure!(ids.len()<=1,"WPS block receipt ambiguity");
    if let Some(id)=ids.first(){
        let target=retry_target(group,parent,name);
        let recorded:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM allocation_retry_attempt WHERE provider=?1 AND target=?2 AND attempt=?3)",params!["wps",target,id],|r|r.get(0))?;
        if recorded{retry::confirmed(&tx,"wps",&target,id,utc_now()?)?;}
        tx.execute("UPDATE wps_block_attempt SET disposition='settled',updated_at=unixepoch() WHERE id=?1 AND disposition='positive_unsettled'",[id])?;
        tx.execute("DELETE FROM wps_block_attempt WHERE target_id=(SELECT target_id FROM wps_block_attempt WHERE id=?1) AND disposition='settled' AND id!=?1",[id])?;
    }
    tx.commit()?;Ok(())
}

/// Ordinary baseline recovery cannot erase or ignore durable block evidence.
pub(super) fn has_evidence_for_rebuild(state:&Path,scope:Option<&LocalExcludedScope<'_>>)->Result<bool>{
    // Noncreating authority probe also blocks orphan initializer artifacts,
    // surviving sidecars and bounded in-flight first initialization.
    let exists=cloudsync_workspace_state::existing_authority_present_scoped(state,scope)?;
    if !legacy_names(state)?.is_empty(){return Ok(true)}
    if !exists{return Ok(false)}
    let (_,has)=cloudsync_workspace_state::inspect_qualified_authority_scoped(state,scope,|c,_|{
        // Same qualified read-only state snapshot; host intent remains a
        // separate authority from SDK allocation/native block tickets.
        if cloudsync_workspace_state::transfer_intent::has_pending_evidence(c)?{return Ok(true)}
        let anchor_version:Option<i64>=c.query_row("SELECT version FROM schema_versions WHERE module=?1",[ANCHOR_MODULE],|r|r.get(0)).optional()?;
        if let Some(version)=anchor_version{ensure!(version==1,"WPS legacy anchor schema unknown");let latched:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_legacy_hold)",[],|r|r.get(0))?;if latched{return Ok(true)}}
        let retry_version:Option<i64>=c.query_row("SELECT version FROM schema_versions WHERE module='upload_allocation_retry'",[],|r|r.get(0)).optional()?;
        if let Some(version)=retry_version{
            ensure!(version==1,"WPS remote allocation retry schema unknown");
            let unknown:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM allocation_retry_attempt WHERE provider='wps' AND outcome IN ('armed','uncertain'))",[],|r|r.get(0))?;
            if unknown{return Ok(true)}
        }else{
            let orphan:i64=c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'allocation_retry_%'",[],|r|r.get(0))?;
            ensure!(orphan==0,"WPS allocation retry orphaned schema");
        }
        let version:Option<i64>=c.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
        let count:i64=c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'wps_block_%' ",[],|r|r.get(0))?;
        if version.is_none(){ensure!(count==0,"WPS orphaned state schema");return Ok(false)}
        ensure!(version==Some(VERSION),"WPS durable journal schema unknown");
        Ok(c.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_attempt WHERE disposition IN ('active','positive_unsettled')) OR EXISTS(SELECT 1 FROM wps_block_legacy_receipt WHERE publication!='before_commit')",[],|r|r.get(0))?)
    })?;
    Ok(has)
}

/// Exact original imported receipt, including the old creation-time proof.
/// Never consult the former JSON file after migration for host recovery.
#[derive(Debug)]
pub struct ImportedBlockReceipt{
    pub leaf:String,pub raw_digest:String,pub created_ns:Option<i64>,
    pub publication:BlockPublication,pub already_retired:bool,
}
/// Decide which archive digest is actually needed from existing receipt
/// metadata, before touching the potentially large private archive. The choice
/// is not a publication/replay grant; the exact receipt is re-qualified below.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ImportedBlockRecoveryDigest {
    Blake3,
    ExplicitLegacySha256,
}

fn recovery_digest_choice(c:&Connection,group:i64,parent:i64,name:&str,size:u64,b3:&str,revision:&str,explicit:bool)->Result<Option<ImportedBlockRecoveryDigest>>{
    ensure!(!c.query_row("SELECT EXISTS(SELECT 1 FROM wps_block_legacy_receipt WHERE target_id IS NULL AND publication='unknown')",[],|r|r.get::<_,bool>(0))?,"WPS unresolved legacy receipt scope; retained");
    let mut q=c.prepare("SELECT a.namespace,a.leaf,substr(a.raw_record,1,65536),a.host_retired_rev,a.publication
        FROM wps_block_legacy_receipt a LEFT JOIN wps_block_target t ON a.target_id=t.id
        WHERE (t.group_id=?1 AND t.parent_id=?2 AND t.collision_name=?3) OR a.host_retired_rev=?4")?;
    let rows=q.query_map(params![group,parent,name.to_lowercase(),revision],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<Vec<u8>>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,String>(4)?)))?;
    let mut native=false;
    let mut legacy=false;
    for row in rows {
        let (namespace,leaf,first,retired,publication)=row?;
        ensure!(publication!="unknown"&&namespace!="unknown","WPS unresolved legacy receipt; retained");
        let qualified=parse_legacy_scope(&leaf,first.as_deref().context("WPS imported receipt unavailable")?)?;
        ensure!(qualified.namespace==namespace,"WPS imported receipt namespace changed");
        let same=qualified.group==group&&qualified.parent==parent&&qualified.name==name&&qualified.scope["size"]==size;
        if retired.as_deref()==Some(revision){ensure!(same,"WPS retired receipt identity differs")}
        if !same{continue}
        match qualified.namespace{
            "sha256"=>legacy=true,
            "b3"=>{
                let matches=qualified.scope["blake3"]==b3;
                if retired.as_deref()==Some(revision){ensure!(matches,"WPS retired BLAKE3 receipt differs")}
                native|=matches;
            }
            _=>bail!("WPS imported receipt namespace unknown"),
        }
    }
    if legacy{
        ensure!(explicit,"WPS SHA256 legacy recovery requires explicit Verify; original evidence retained");
        Ok(Some(ImportedBlockRecoveryDigest::ExplicitLegacySha256))
    }else if native{
        Ok(Some(ImportedBlockRecoveryDigest::Blake3))
    }else{Ok(None)}
}

pub(super) fn legacy_recovery_digest(state:&Path,scope:Option<&LocalExcludedScope<'_>>,group:i64,parent:i64,name:&str,size:u64,b3:&str,revision:&str,explicit:bool)->Result<Option<ImportedBlockRecoveryDigest>>{
    ensure!(group>0&&parent>=0&&!name.is_empty()&&hex_exact(revision,32)&&hex_exact(b3,64),"WPS recovery scope invalid");
    if !state.try_exists()?{ensure!(scope.is_none(),"WPS owned scoped state directory unavailable");return Ok(None)}
    let c=if cloudsync_workspace_state::existing_authority_present_scoped(state,scope)?{
        open_existing(state,scope)?
    }else if legacy_names(state)?.is_empty(){return Ok(None)}
    else{open(state,scope)?};
    recovery_digest_choice(&c,group,parent,name,size,b3,revision,explicit)
}

pub(super) fn legacy_for_recovery(state:&Path,scope:Option<&LocalExcludedScope<'_>>,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,sha256:&str,revision:&str)->Result<Option<ImportedBlockReceipt>>{
    legacy_for_recovery_selected(state,scope,group,parent,name,size,sha1,b3,Some(sha256),revision)
}

pub(super) fn legacy_for_recovery_selected(state:&Path,scope:Option<&LocalExcludedScope<'_>>,group:i64,parent:i64,name:&str,size:u64,sha1:&str,b3:&str,sha256:Option<&str>,revision:&str)->Result<Option<ImportedBlockReceipt>>{
    ensure!(hex_exact(revision,32)&&hex_exact(sha1,40)&&hex_exact(b3,64)&&sha256.is_none_or(|s|hex_exact(s,64)),"WPS recovery scope invalid");
    let c=open(state,scope)?;
    // Recheck a native-only selection against actual receipt authority; never
    // silently ignore a SHA256 candidate introduced after the first observation.
    if sha256.is_none(){recovery_digest_choice(&c,group,parent,name,size,b3,revision,false)?;}
    let newbase=format!("wps-block-session-b3-{}",blake3::hash(&serde_json::to_vec(&json!([group,parent,name,size,sha1,b3]))?).to_hex());
    let oldbase=sha256.map(|digest|->Result<String>{
        Ok(format!("wps-block-session-{}",blake3::hash(&serde_json::to_vec(&json!([group,parent,name,size,sha1,digest]))?).to_hex()))
    }).transpose()?;
    let newname=format!("{newbase}.json");let oldname=oldbase.as_ref().map(|base|format!("{base}.json"));
    let newsaved=format!("{newbase}.unpublished-{revision}.json");let oldsaved=oldbase.as_ref().map(|base|format!("{base}.unpublished-{revision}.json"));
    let matches:Vec<(String,String,Option<i64>,Vec<u8>,Option<String>)>={
        let mut q=c.prepare("SELECT leaf,source_b3,source_creation_ns,raw_record,host_retired_rev FROM wps_block_legacy_receipt WHERE leaf IN (?1,?2,?3,?4) OR host_retired_rev=?5")?;
        let rows=q.query_map(params![newname,oldname,newsaved,oldsaved,revision],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    ensure!(matches.len()<=1,"WPS legacy block recovery receipt ambiguous");
    let Some((leaf,raw_digest,created_ns,raw,retired))=matches.into_iter().next()else{return Ok(None)};
    ensure!(blake3::hash(&raw).to_hex().as_str()==raw_digest,"WPS imported raw receipt differs");
    let qualified=parse_legacy_scope(&leaf,&raw)?;
    ensure!(qualified.group==group&&qualified.parent==parent&&qualified.name==name&&qualified.scope["size"]==size&&qualified.scope["sha1"]==sha1&&
        if qualified.namespace=="sha256"{sha256.is_some_and(|digest|qualified.scope["sha256"]==digest)}else{qualified.scope["blake3"]==b3},"WPS imported archive scope differs");
    let publication=inspect_block_journal_scope(&raw,&qualified.scope)?;
    let already_retired=retired.as_deref()==Some(revision)||leaf==newsaved||oldsaved.as_deref()==Some(leaf.as_str());
    Ok(Some(ImportedBlockReceipt{leaf,raw_digest,created_ns,publication,already_retired}))
}
pub(super) fn retire_imported_for_host(state:&Path,scope:Option<&LocalExcludedScope<'_>>,receipt:&ImportedBlockReceipt,revision:&str)->Result<()>{
    ensure!(receipt.publication==BlockPublication::BeforeCommit&&hex_exact(revision,32),"WPS imported host receipt not conclusively unpublished");
    let mut c=open(state,scope)?;
    let tx=c.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (group,parent,name):(i64,i64,String)=tx.query_row("SELECT t.group_id,t.parent_id,t.exact_name FROM wps_block_legacy_receipt a JOIN wps_block_target t ON a.target_id=t.id WHERE a.leaf=?1 AND a.source_b3=?2 AND a.publication='before_commit'",params![receipt.leaf,receipt.raw_digest],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
    ensure!(!target_is_blocked(&tx,group,parent,&name)?,"WPS other unresolved block publication protects this target");
    ensure!(tx.execute("UPDATE wps_block_legacy_receipt SET host_retired_rev=?1 WHERE leaf=?2 AND source_b3=?3 AND publication='before_commit' AND (host_retired_rev IS NULL OR host_retired_rev=?1)",params![revision,receipt.leaf,receipt.raw_digest])?==1,"WPS imported host receipt changed");
    tx.commit()?;Ok(())
}

pub(super) fn positive_candidate(state:&Path,scope:Option<&LocalExcludedScope<'_>>,group:i64,parent:i64,name:&str,size:u64,sha1:&str,file_id:i64,version:i64)->Result<Option<String>>{
    if !cloudsync_workspace_state::existing_authority_present_scoped(state,scope)?{return Ok(None)}
    let c=open_existing(state,scope)?;
    let wire:Option<String>=c.query_row("SELECT a.wire_b3 FROM wps_block_attempt a JOIN wps_block_target t ON t.id=a.target_id WHERE t.group_id=?1 AND t.parent_id=?2 AND a.name=?3 AND a.wire_size=?4 AND a.wire_sha1=?5 AND a.response_id=?6 AND a.response_version=?7 AND a.disposition='positive_unsettled'",
       params![group,parent,name,size,sha1,file_id,version],|r|r.get(0)).optional()?;
    Ok(wire)
}
#[cfg(test)]
mod tests{
    use super::*;
    use super::super::{block_journal_record,block_journal_identity_record,block_journal_session_for_phase};
    fn scope(name:&str,b3:char)->Scope{Scope{group:1,parent:0,name:name.into(),size:20,sha1:"a".repeat(40),wire_b3:b3.to_string().repeat(64)}}
    fn write(r:&mut Receipt,scope:&Scope,seq:u64,phase:&str,parts:&[Value],n:Option<u64>)->Result<()>{
        let session=block_journal_session_for_phase(phase,"synthetic-key","synthetic-store","synthetic-id");
        r.append_synced(&block_journal_record(seq,phase,&scope.json(),&session,parts,n)?)
    }
    #[test]fn product_block_state_db_repeated_unpublished_has_only_latest_receipt()->Result<()>{
        let tmp=tempfile::tempdir()?;
        for i in 0..20{
            let scope=scope("synthetic.bin",'b');
            let now=100000+(i as i64)*86401; let mut r=Receipt::reserve_at(tmp.path(),None,scope.clone(),None,Some(now))?;
            write(&mut r,&scope,0,"create-armed",&[],None)?;
            write(&mut r,&scope,1,"created",&[],None)?;
            let id=r.id().to_owned();drop(r);retire_unpublished_at(tmp.path(),None,&id,Some(now))?;
            let c=open(tmp.path(),None)?;
            assert_eq!(c.query_row("SELECT unpublished_count FROM wps_block_summary",[],|r|r.get::<_,i64>(0))?,i+1);
            assert_eq!(c.query_row("SELECT COUNT(*) FROM wps_block_attempt",[],|r|r.get::<_,i64>(0))?,1);
        }
        assert!(tmp.path().join("state.db").is_file());
        assert!(legacy_names(tmp.path())?.is_empty());
        Ok(())
    }
    #[test]fn product_block_state_db_armed_different_wire_holds_until_exact_positive_settle()->Result<()>{
        let tmp=tempfile::tempdir()?;let s=scope("synthetic.bin",'b');
        let mut r=Receipt::reserve(tmp.path(),None,s.clone(),None)?;
        let parts=vec![json!({"part_number":1,"md5":"a".repeat(32),"etag":"synthetic-etag"})];
        for (seq,phase) in ["create-armed","created","part-ticket-armed","part-send-armed","part-observed","merge-ticket-armed","merge-send-armed","commit-armed"].iter().enumerate(){
            let observed=seq>=4;
            write(&mut r,&s,seq as u64,phase,if observed{&parts}else{&[]},if *phase=="part-observed"{Some(20)}else{None})?;
        }
        assert!(Receipt::reserve(tmp.path(),None,scope("SYNTHETIC.bin",'c'),None).is_err());
        assert!(retire_unpublished(tmp.path(),None,r.id()).is_err());
        write(&mut r,&s,8,"commit-response-seen",&parts,None)?;
        r.append_synced(&block_journal_identity_record(9,1,17,3)?)?;
        drop(r);
        assert!(require_clear_target(tmp.path(),None,1,0,"synthetic.bin").is_err());
        assert_eq!(positive_candidate(tmp.path(),None,1,0,"synthetic.bin",20,&s.sha1,17,3)?,Some(s.wire_b3.clone()));
        assert_eq!(observed_block_parts(tmp.path(),None,&s,17,3)?,1); assert!(observed_block_parts(tmp.path(),None,&s,17,4).is_err()); settle(tmp.path(),None,1,0,"synthetic.bin",20,&s.sha1,17,3)?; assert_eq!(observed_block_parts(tmp.path(),None,&s,17,3)?,1);
        require_clear_target(tmp.path(),None,1,0,"synthetic.bin")?;
        Ok(())
    }
    #[test]fn integrated_budget_atomic_arm_and_deferred_reserve_no_stale_active()->Result<()>{
        let tmp=tempfile::tempdir()?; let s=scope("synthetic.bin",'b');
        let mut r=Receipt::reserve_at(tmp.path(),None,s.clone(),None,Some(100))?;
        let c=open(tmp.path(),None)?;
        assert_eq!(c.query_row("SELECT COUNT(*) FROM allocation_retry_attempt",[],|r|r.get::<_,i64>(0))?,0);
        let unstarted=r.id().to_owned(); drop(r); retire_unpublished_at(tmp.path(),None,&unstarted,Some(100))?;
        assert_eq!(c.query_row("SELECT COUNT(*) FROM wps_block_attempt",[],|r|r.get::<_,i64>(0))?,0);
        let mut r=Receipt::reserve_at(tmp.path(),None,s.clone(),None,Some(100))?;
        write(&mut r,&s,0,"create-armed",&[],None)?;
        let (budget,receipt):(i64,i64)=c.query_row("SELECT (SELECT COUNT(*) FROM allocation_retry_attempt WHERE outcome='armed'),(SELECT COUNT(*) FROM wps_block_event WHERE phase='create-armed')",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        assert_eq!((budget,receipt),(1,1));
        let id=r.id().to_owned();drop(r);retire_unpublished_at(tmp.path(),None,&id,Some(101))?;
        let check=Receipt::reserve_at(tmp.path(),None,scope("SYNTHETIC.bin",'c'),None,Some(105));
        assert!(matches!(check,Err(ref e) if e.downcast_ref::<retry::RetryDeferred>().is_some()));
        assert_eq!(c.query_row("SELECT COUNT(*) FROM wps_block_attempt WHERE disposition='active'",[],|r|r.get::<_,i64>(0))?,0);
        let mut r=Receipt::reserve_at(tmp.path(),None,scope("SYNTHETIC.bin",'c'),None,Some(111))?;
        let next=scope("SYNTHETIC.bin",'c');write(&mut r,&next,0,"create-armed",&[],None)?;
        assert!(Receipt::reserve_at(tmp.path(),None,scope("synthetic.bin",'d'),None,Some(999999)).is_err());
        Ok(())
    }
    fn old_fixture(dir:&Path,name:&str)->Result<(String,Vec<u8>)>{
        let sha1="a".repeat(40);let sha256="c".repeat(64);
        let sc=json!({"group_id":1,"parent_id":0,"name":name,"size":20,"sha1":sha1,"sha256":sha256});
        let leaf=format!("wps-block-session-{}.unpublished-{}.json",blake3::hash(&serde_json::to_vec(&json!([1,0,name,20,sha1,sha256]))?).to_hex(),"a".repeat(32));
        let mut bytes=block_journal_record(0,"create-armed",&sc,&Value::Null,&[],None)?;
        bytes.extend_from_slice(&block_journal_record(1,"created",&sc,&block_journal_session_for_phase("created","key","store","upload-id"),&[],None)?);
        fs::write(dir.join(&leaf),&bytes)?;Ok((leaf,bytes))
    }
    #[test]fn legacy_change_after_reserve_cannot_authorize_new_remote_create()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();let (leaf,mut raw)=old_fixture(dir,"old.bin")?;
        let s=scope("fresh.bin",'b');let mut r=Receipt::reserve(dir,None,s.clone(),None)?;
        raw.extend_from_slice(b"late writer");fs::write(dir.join(leaf),raw)?;
        assert!(write(&mut r,&s,0,"create-armed",&[],None).is_err());
        let c=cloudsync_workspace_state::open_existing(dir)?;
        let events:i64=c.query_row("SELECT count(*) FROM wps_block_event",[],|r|r.get(0))?;
        let budget:i64=c.query_row("SELECT count(*) FROM allocation_retry_attempt",[],|r|r.get(0))?;
        assert_eq!((events,budget),(0,0));Ok(())
    }
    #[test]fn legacy_change_after_parts_cannot_authorize_namespace_commit()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();let (leaf,mut raw)=old_fixture(dir,"old.bin")?;
        let s=scope("fresh.bin",'b');let mut r=Receipt::reserve(dir,None,s.clone(),None)?;
        let parts=vec![json!({"part_number":1,"md5":"a".repeat(32),"etag":"synthetic"})];
        for (seq,phase) in ["create-armed","created","part-ticket-armed","part-send-armed","part-observed","merge-ticket-armed","merge-send-armed"].iter().enumerate(){
            let observed=seq>=4;
            write(&mut r,&s,seq as u64,phase,if observed{&parts}else{&[]},if *phase=="part-observed"{Some(20)}else{None})?;
        }
        raw.extend_from_slice(b"late writer");fs::write(dir.join(leaf),raw)?;
        assert!(write(&mut r,&s,7,"commit-armed",&parts,None).is_err());
        let c=cloudsync_workspace_state::open_existing(dir)?;
        let arm:i64=c.query_row("SELECT count(*) FROM wps_block_event WHERE phase='commit-armed'",[],|r|r.get(0))?;
        assert_eq!(arm,0);
        let active:i64=c.query_row("SELECT count(*) FROM wps_block_attempt WHERE disposition='active'",[],|r|r.get(0))?;
        assert_eq!(active,1);Ok(())
    }
    #[test]fn legacy_same_leaf_append_detected_permanent_latch_and_original_raw_kept()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();let (leaf,raw)=old_fixture(dir,"legacy-a.bin")?;
        let c=open(dir,None)?;let old=read_anchor(&c,&leaf)?.unwrap();
        assert_eq!(old.size,raw.len() as u64);drop(c);
        require_clear_target(dir,None,1,0,"legacy-a.bin")?;
        let mut changed=raw.clone();changed.extend_from_slice(b"synthetic stale writer appended content\n");
        fs::write(dir.join(&leaf),changed)?;
        assert!(require_clear_target(dir,None,1,0,"legacy-a.bin").is_err());
        // Restoring same bytes does not undo the durable stop.
        fs::write(dir.join(&leaf),&raw)?;
        assert!(require_clear_target(dir,None,1,0,"other.bin").is_err());
        let c=cloudsync_workspace_state::open_existing(dir)?;
        let row:Vec<u8>=c.query_row("SELECT raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|r.get(0))?;
        assert_eq!(row,raw);assert_eq!(read_anchor(&c,&leaf)?.unwrap(),old);
        let changed:Option<bool>=c.query_row("SELECT raw_changed FROM wps_block_legacy_hold WHERE reason='legacy_anchor_changed'",[],|r|r.get(0))?;
        assert_eq!(changed,Some(true));Ok(())
    }
    #[test]fn legacy_same_name_same_bytes_new_file_still_latches()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();let (leaf,raw)=old_fixture(dir,"legacy-b.bin")?;
        drop(open(dir,None)?);
        fs::rename(dir.join(&leaf),dir.join("parked-original"))?;
        fs::write(dir.join(&leaf),&raw)?;
        assert!(require_clear_target(dir,None,1,0,"other.bin").is_err());
        let c=cloudsync_workspace_state::open_existing(dir)?;
        let changed:Option<bool>=c.query_row("SELECT raw_changed FROM wps_block_legacy_hold WHERE reason='legacy_anchor_changed'",[],|r|r.get(0))?;
        assert_eq!(changed,Some(false));Ok(())
    }
    #[test]fn new_leaf_after_marker_holds_even_if_removed()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();old_fixture(dir,"first.bin")?;drop(open(dir,None)?);
        let (leaf,_)=old_fixture(dir,"late.bin")?;
        assert!(require_clear_target(dir,None,1,0,"other.bin").is_err());
        fs::remove_file(dir.join(leaf))?;
        assert!(require_clear_target(dir,None,1,0,"other.bin").is_err());
        Ok(())
    }
    #[test]fn unknown_cache_never_partial_imports_existing_valid_record()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();old_fixture(dir,"first.bin")?;
        fs::write(dir.join("wps-block-cache.json"),b"synthetic unknown legacy cache")?;
        assert!(open(dir,None).is_err());
        let c=cloudsync_workspace_state::open_existing(dir)?;
        let count:i64=c.query_row("SELECT count(*) FROM wps_block_legacy_receipt",[],|r|r.get(0))?;
        assert_eq!(count,0);assert!(dir.join("wps-block-cache.json").exists());
        Ok(())
    }
    #[test]fn prior_import_exact_raw_only_can_upgrade_missing_anchor()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();let (leaf,raw)=old_fixture(dir,"legacy-c.bin")?;
        let c=open(dir,None)?;let old=read_anchor(&c,&leaf)?.unwrap();
        c.execute("DELETE FROM wps_block_legacy_anchor WHERE leaf=?1",[&leaf])?;drop(c);
        let c=open(dir,None)?;assert_eq!(read_anchor(&c,&leaf)?.unwrap(),old);
        let actual:Vec<u8>=c.query_row("SELECT raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|r.get(0))?;
        assert_eq!(actual,raw);Ok(())
    }
    #[test]fn legacy_recovery_digest_is_selected_before_archive_pass()->Result<()>{
        let tmp=tempfile::tempdir()?;let dir=tmp.path();
        let revision="a".repeat(32);let b3="b".repeat(64);let sha1="a".repeat(40);
        assert_eq!(legacy_recovery_digest(dir,None,1,0,"missing.bin",20,&b3,&revision,false)?,None);
        let (legacy_leaf,legacy_raw)=old_fixture(dir,"legacy.bin")?;
        let sc=json!({"group_id":1,"parent_id":0,"name":"native.bin","size":20,"sha1":sha1,"blake3":b3});
        let leaf=format!("wps-block-session-b3-{}.json",blake3::hash(&serde_json::to_vec(&json!([1,0,"native.bin",20,sha1,b3]))?).to_hex());
        let native_raw=block_journal_record(0,"create-armed",&sc,&Value::Null,&[],None)?;
        fs::write(dir.join(&leaf),&native_raw)?;
        assert_eq!(legacy_recovery_digest(dir,None,1,0,"missing.bin",20,&b3,&revision,false)?,None);
        assert_eq!(legacy_recovery_digest(dir,None,1,0,"native.bin",20,&b3,&revision,false)?,Some(ImportedBlockRecoveryDigest::Blake3));
        assert!(legacy_for_recovery_selected(dir,None,1,0,"native.bin",20,&sha1,&b3,None,&revision)?.is_some());
        assert!(legacy_recovery_digest(dir,None,1,0,"legacy.bin",20,&b3,&revision,false).is_err());
        assert!(legacy_for_recovery_selected(dir,None,1,0,"legacy.bin",20,&sha1,&b3,None,&revision).is_err());
        assert_eq!(legacy_recovery_digest(dir,None,1,0,"legacy.bin",20,&b3,&revision,true)?,Some(ImportedBlockRecoveryDigest::ExplicitLegacySha256));
        assert!(legacy_for_recovery_selected(dir,None,1,0,"legacy.bin",20,&sha1,&b3,Some(&"c".repeat(64)),&revision)?.is_some());
        assert_eq!(fs::read(dir.join(&legacy_leaf))?,legacy_raw);
        assert_eq!(fs::read(dir.join(&leaf))?,native_raw);
        Ok(())
    }
    #[test]fn product_legacy_sha256_migration_preserves_raw_and_no_new_json()->Result<()>{
        let tmp=tempfile::tempdir()?;let sha1="a".repeat(40);let sha256="c".repeat(64);
        let sc=json!({"group_id":1,"parent_id":0,"name":"legacy.bin","size":20,"sha1":sha1,"sha256":sha256});
        let leaf=format!("wps-block-session-{}.json",blake3::hash(&serde_json::to_vec(&json!([1,0,"legacy.bin",20,sha1,sha256]))?).to_hex());
        let mut bytes=block_journal_record(0,"create-armed",&sc,&Value::Null,&[],None)?;
        bytes.extend_from_slice(&block_journal_record(1,"created",&sc,&block_journal_session_for_phase("created","key","store","upload-id"),&[],None)?);
        fs::write(tmp.path().join(&leaf),&bytes)?;
        let c=open(tmp.path(),None)?;
        let row:(String,String,Vec<u8>)=c.query_row("SELECT namespace,publication,raw_record FROM wps_block_legacy_receipt WHERE leaf=?1",[&leaf],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!(row,("sha256".into(),"before_commit".into(),bytes.clone()));
        assert_eq!(fs::read(tmp.path().join(&leaf))?,bytes);
        drop(c);require_clear_target(tmp.path(),None,1,0,"legacy.bin")?;
        assert_eq!(legacy_names(tmp.path())?.len(),1);
        Ok(())
    }
}

// Exact local receipt readback; never expose opaque provider session fields.
pub(super) fn observed_block_parts(state:&Path,owner:Option<&LocalExcludedScope<'_>>,scope:&Scope,id:i64,version:i64)->Result<usize>{
    ensure!(id>0&&version>0,"WPS block identity invalid");
    let mut c=match owner{Some(owner)=>cloudsync_workspace_state::open_existing_scoped(state,owner)?,None=>cloudsync_workspace_state::open_existing(state)?};
    let tx=c.transaction_with_behavior(TransactionBehavior::Deferred)?;
    let schema:Option<i64>=tx.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    ensure!(schema==Some(VERSION),"WPS block journal schema unavailable");
    let matches:Vec<(String,i64,i64)>={
        let mut q=tx.prepare("SELECT a.id,a.next_seq,a.event_bytes FROM wps_block_attempt a JOIN wps_block_target t ON t.id=a.target_id WHERE t.group_id=?1 AND t.parent_id=?2 AND a.name=?3 AND a.wire_size=?4 AND a.wire_sha1=?5 AND a.wire_b3=?6 AND a.response_id=?7 AND a.response_version=?8 AND a.disposition IN ('settled','positive_unsettled')")?;
        let rows=q.query_map(params![scope.group,scope.parent,scope.name,scope.size,scope.sha1,scope.wire_b3,id,version],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    ensure!(matches.len()==1,"WPS block positive receipt not unique");
    let (attempt,next_seq,event_bytes)=&matches[0];
    ensure!((1..=30007).contains(next_seq)&&*event_bytes>0&&*event_bytes<=MAX_RECEIPT as i64,"WPS block counters invalid");
    let mut q=tx.prepare("SELECT seq,phase,record FROM wps_block_event WHERE attempt_id=?1 ORDER BY seq")?;
    let mut rows=q.query([attempt])?;
    let mut raw=Vec::with_capacity(*event_bytes as usize);
    let mut pos=0i64;
    let mut parts=0usize;
    while let Some(row)=rows.next()?{
        let seq:i64=row.get(0)?;
        let phase:String=row.get(1)?;
        let record:Vec<u8>=row.get(2)?;
        ensure!(seq==pos&&record.len()<=65536&&record.ends_with(b"\n")&&raw.len()+record.len()<=MAX_RECEIPT,"WPS block receipt bounds/order differ");
        let item:Value=serde_json::from_slice(&record)?;
        ensure!(item["sequence"]==seq&&item["phase"]==phase,"WPS block receipt event columns differ");
        if phase=="part-observed"{parts+=1;}
        raw.extend_from_slice(&record);
        pos+=1;
    }
    ensure!(pos==*next_seq&&raw.len()==*event_bytes as usize,"WPS block receipt counters differ");
    ensure!(inspect_block_journal_scope(&raw,&scope.json())?==BlockPublication::ResponseIdentity(id,version),"WPS block receipt exact positive identity absent");
    Ok(parts)
}

#[cfg(test)]
mod concurrent_existing_wps_authority_tests{
    use super::*;
    #[test]fn settle_positive_clear_wait_for_same_first_authority()->Result<()>{
        let d=tempfile::tempdir()?;let c=open(d.path(),None)?;drop(c);
        let marker=d.path().join(".cloudsync-state-v1");let marker_bytes=fs::read(&marker)?;
        let main=d.path().join("state.db");let pending=d.path().join("synthetic-first-initializer.sqlite");
        // Synthetic fixture isolates the exact witness→main visibility gap;
        // never perform such a rename on a caller's real state.
        fs::rename(&main,&pending)?;
        // Readers wait for a first start of the last two seconds only. Preparing
        // this one may already have taken longer on a busy machine.
        fs::OpenOptions::new().write(true).open(&marker)?.set_modified(std::time::SystemTime::now())?;
        let publisher=std::thread::spawn(move||->Result<()>{std::thread::sleep(std::time::Duration::from_millis(150));fs::rename(&pending,&main)?;Ok(())});
        let mut readers=Vec::new();
        for i in 0..3{
            let dir=d.path().to_owned();
            readers.push(std::thread::spawn(move||->Result<()>{
                match i{
                    0=>settle(&dir,None,1,0,"small.bin",20,&"a".repeat(40),17,3)?,
                    1=>{assert_eq!(positive_candidate(&dir,None,1,0,"small.bin",20,&"a".repeat(40),17,3)?,None);}
                    _=>require_clear_target(&dir,None,1,0,"small.bin")?,
                }
                Ok(())
            }));
        }
        publisher.join().unwrap()?;for t in readers{t.join().unwrap()?;}
        assert_eq!(fs::read(&marker)?,marker_bytes);
        let c=open_existing(d.path(),None)?;
        assert_eq!(c.query_row("SELECT COUNT(*) FROM wps_block_attempt",[],|r|r.get::<_,i64>(0))?,0);Ok(())
    }
    #[test]fn rebuild_probe_never_bypasses_orphan_state_authority()->Result<()>{
        let d=tempfile::tempdir()?;
        assert!(!has_evidence_for_rebuild(d.path(),None)?);
        for leaf in [".cloudsync-state-init-AbCd12.sqlite","state.db-wal"]{
            let path=d.path().join(leaf);
            fs::write(&path,b"unknown fixture")?;
            assert!(has_evidence_for_rebuild(d.path(),None).is_err());
            assert_eq!(fs::read(&path)?,b"unknown fixture");
            assert!(!d.path().join("state.db").exists());
            assert!(!d.path().join(".cloudsync-state-v1").exists());
            fs::remove_file(path)?;
        }
        assert!(!has_evidence_for_rebuild(d.path(),None)?);
        assert_eq!(fs::read_dir(d.path())?.count(),0);Ok(())
    }
    #[test]fn absent_or_stale_authority_all_three_fail_closed_without_create()->Result<()>{
        let d=tempfile::tempdir()?;
        settle(d.path(),None,1,0,"small.bin",20,&"a".repeat(40),17,3)?;
        assert_eq!(positive_candidate(d.path(),None,1,0,"small.bin",20,&"a".repeat(40),17,3)?,None);
        require_clear_target(d.path(),None,1,0,"small.bin")?;
        assert!(!d.path().join("state.db").exists());
        let c=open(d.path(),None)?;drop(c);
        let marker=d.path().join(".cloudsync-state-v1");let f=fs::OpenOptions::new().write(true).open(&marker)?;
        f.set_times(fs::FileTimes::new().set_modified(std::time::SystemTime::now()-std::time::Duration::from_secs(60)))?;drop(f);
        let marker_bytes=fs::read(&marker)?;
        // Deliberately remove only the known synthetic staged test authority.
        fs::rename(d.path().join("state.db"),d.path().join("synthetic-missing-main.sqlite"))?;
        assert!(settle(d.path(),None,1,0,"small.bin",20,&"a".repeat(40),17,3).is_err());
        assert!(positive_candidate(d.path(),None,1,0,"small.bin",20,&"a".repeat(40),17,3).is_err());
        assert!(require_clear_target(d.path(),None,1,0,"small.bin").is_err());
        assert!(!d.path().join("state.db").exists());assert_eq!(fs::read(marker)?,marker_bytes);
        fs::write(d.path().join("state.db"),b"synthetic corrupt")?;
        assert!(settle(d.path(),None,1,0,"small.bin",20,&"a".repeat(40),17,3).is_err());
        assert_eq!(fs::read(d.path().join("state.db"))?,b"synthetic corrupt");Ok(())
    }
}
