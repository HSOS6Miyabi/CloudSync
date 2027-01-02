//! The first opt-in ordinary Direct processor catalog. Dedicated active-grant
//! state only; never opens the legacy index or adopts an existing database.
//! The host arms exactly one bounded attempt before calling P6 transport and
//! compares the exact retained candidate set before atomically acknowledging
//! its verified receipt. An unresolved attempt is sticky, never replayed here.
use cloudsync_base::{allow_roots::{Binding, Scope, Selection},managed_local_security as security,processor_policy::{Policy, Compression, NameMode}};
use crate::{direct_s3_catalog_enrollment::ActiveS3Grant,remote_store::direct_s3_pack_split::{CommittedPackGenerationReceipt,CommittedSplitV4Receipt}};
use cloudsync_formats::{large_file_chunk_policy::{LargeFileSplitPolicyV2, SplitSettingV2},repository_key_codec::PublicParameters,large_file_streaming_chunk::WireSplitOutcome};
use super::direct_processor_dispatch::{HeldProcessorSource, PackTransportCommit, SplitTransportCommit, supported_raw_split_config};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, DropBehavior, OpenFlags, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fs::{self, File}, path::PathBuf, sync::Arc};

const LEAF: &str = "ordinary-processor-catalog-v1.sqlite";
const APP: i64 = 0x43535031; // CSP1; independent from Direct/draft schemas.
const MAX_RECORD: usize = 2 * 1024 * 1024;
const MAX_ROWS: usize = 128;
const META: &str = "CREATE TABLE cs_processor_meta_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),owner_raw BLOB NOT NULL,owner_digest TEXT NOT NULL,policy_raw BLOB NOT NULL,policy_digest TEXT NOT NULL,split_raw BLOB NOT NULL,split_digest TEXT NOT NULL,selection_raw BLOB NOT NULL,selection_digest TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=0))";
const PENDING: &str = "CREATE TABLE cs_processor_pending_v1(slot INTEGER PRIMARY KEY CHECK(slot=1),operation TEXT NOT NULL,plan_raw BLOB NOT NULL,plan_digest TEXT NOT NULL,prior_generation INTEGER NOT NULL CHECK(prior_generation>=0),prior_catalog_digest TEXT NOT NULL)";
const ACK: &str = "CREATE TABLE cs_processor_ack_v1(path TEXT PRIMARY KEY,operation TEXT NOT NULL,row_raw BLOB NOT NULL,row_digest TEXT NOT NULL) WITHOUT ROWID";

fn hash(raw: &[u8]) -> String { blake3::hash(raw).to_hex().to_string() }
fn valid_digest(s: &str) -> bool { s.len()==64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn bytes<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let raw = serde_json::to_vec(v)?;
    ensure!(!raw.is_empty() && raw.len()<=MAX_RECORD, "processor catalog record extent"); Ok(raw)
}
fn checked_raw(raw: &[u8], seal: &str) -> Result<()> {
    ensure!(!raw.is_empty() && raw.len()<=MAX_RECORD && valid_digest(seal) && hash(raw)==seal,
        "processor catalog sealed value changed"); Ok(())
}
fn schema(db: &Connection, fresh: bool) -> Result<()> {
    let n: i64 = db.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
    let t: i64 = db.query_row("SELECT count(*) FROM sqlite_temp_master",[],|r|r.get(0))?;
    let attached: i64 = db.query_row("SELECT count(*) FROM pragma_database_list WHERE name NOT IN ('main','temp')",[],|r|r.get(0))?;
    ensure!(t==0 && attached==0, "processor catalog foreign schema");
    if fresh { ensure!(n==0, "processor catalog refuses adoption"); return Ok(()); }
    ensure!(n==3, "processor catalog schema count");
    for (name,ddl) in [("cs_processor_meta_v1",META),("cs_processor_pending_v1",PENDING),("cs_processor_ack_v1",ACK)] {
        let exact: i64 = db.query_row("SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name=?1 AND tbl_name=?1 AND sql=?2",params![name,ddl],|r|r.get(0))?;
        ensure!(exact==1, "processor catalog schema changed");
    }
    ensure!(db.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?==APP &&
        db.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?==1, "processor catalog role/version changed");
    Ok(())
}
fn write_tx<T>(db: &mut Connection, action: impl FnOnce(&Transaction<'_>)->Result<T>) -> Result<T> {
    ensure!(db.is_autocommit() && db.query_row("PRAGMA main.synchronous",[],|r|r.get::<_,i64>(0))?==2 &&
        db.query_row("PRAGMA main.journal_mode",[],|r|r.get::<_,String>(0))?=="delete", "processor catalog durable connection required");
    let mut tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let result=action(&tx); tx.set_drop_behavior(DropBehavior::Ignore);
    match result {
        Ok(v)=>{tx.commit().context("processor catalog commit uncertain; retained, no replay")?; Ok(v)},
        Err(e)=>{tx.rollback().context("processor catalog rollback uncertain; discard connection, no replay")?; Err(e)},
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OwnerSeal { binding: Binding, owner_incarnation: String, remote_epoch: String, qualification_digest: String, key_parameters:PublicParameters }
impl OwnerSeal {
    fn current(grant:&ActiveS3Grant,key_parameters:&PublicParameters)->Result<Self>{
        grant.verify()?;
        let out=Self{binding:grant.binding().clone(),owner_incarnation:grant.owner_incarnation().to_owned(),
            remote_epoch:grant.remote_epoch().to_owned(),qualification_digest:grant.qualification_digest()?,key_parameters:key_parameters.clone()};
        ensure!(valid_digest(&out.owner_incarnation)&&valid_digest(&out.remote_epoch)&&valid_digest(&out.qualification_digest)&&key_parameters.scheme==1&&key_parameters.key_version==1&&key_parameters.salt!=[0;32],"processor owner scope invalid"); Ok(out)
    }
}
struct PhysicalDb { path:PathBuf, file:File,id:String }
impl PhysicalDb {
    fn verify(&self,grant:&ActiveS3Grant)->Result<()> {
        ensure!(self.path==grant.catalog_state()?.join(LEAF),"processor catalog path changed");
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::locked_id(&self.file)?==self.id && security::identity(&self.path,false)?==self.id,
            "processor catalog physical identity changed");
        // No unexplained WAL/SHM may exist in this dedicated rollback DB.
        for suffix in ["-wal","-shm"] {
            let p=self.path.with_file_name(format!("{LEAF}{suffix}"));
            match fs::symlink_metadata(p){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>(),_=>anyhow::bail!("processor catalog unexpected sidecar")}
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub(super) enum Layout { Pack, Split }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Candidate {
    relative:String, source_id:String, size:u64, hash:String, logical_id:String,
}
impl Candidate {
    pub(super) fn relative(&self)->&str{&self.relative}
    #[doc(hidden)] pub fn logical_id(&self)->&str{&self.logical_id}
    pub(super) fn source_is(&self,source:&HeldProcessorSource)->bool{
        self.relative==source.relative()&&self.source_id==source.physical_id()&&self.size==source.size()&&self.hash==source.hash()
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Plan {
    operation:String,layout:Layout,repository_id:String,directory_id:Option<String>,parent_id:Option<String>,
    owner_digest:String,policy_digest:String,split_digest:String,selection_digest:String,
    policy_revision:u64,split_revision:u64,split_setting:Option<SplitSettingV2>,prior_generation:u64,prior_catalog_digest:String,sources:Vec<Candidate>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Ack { operation:String,plan_digest:String,plan_raw:Vec<u8>,repository_id:String,layout:Layout,candidate:Candidate,policy_revision:u64,split_revision:u64,host_generation:u64,receipt_raw:Vec<u8> }
// Retain the exact canonical plan after pending clear; a future read-only
// reopen may validate local evidence without reconstructing missing fields.
// This still is not live layout authority or a permitted replay.
fn verify_ack_row(path:&str,operation:&str,raw:&[u8])->Result<()> {
    let ack:Ack=serde_json::from_slice(raw)?;ensure!(bytes(&ack)?==raw&&ack.operation==operation&&ack.candidate.relative.to_lowercase()==path,"processor ACK canonical key mismatch");
    checked_raw(&ack.plan_raw,&ack.plan_digest)?;ensure!(ack.plan_raw.len()<=64*1024,"processor ACK plan extent");
    let plan:Plan=serde_json::from_slice(&ack.plan_raw)?;
    ensure!(bytes(&plan)?==ack.plan_raw&&plan.operation==ack.operation&&plan.repository_id==ack.repository_id&&plan.layout==ack.layout&&
        plan.policy_revision==ack.policy_revision&&plan.split_revision==ack.split_revision&&plan.prior_generation.checked_add(1)==Some(ack.host_generation)&&
        plan.sources.iter().filter(|c|*c==&ack.candidate).count()==1&&valid_digest(&ack.repository_id)&&valid_digest(&ack.candidate.logical_id)&&valid_digest(&ack.candidate.hash)&&
        !ack.receipt_raw.is_empty()&&ack.receipt_raw.len()<=128*1024,"processor ACK sealed plan/receipt mismatch");
    match ack.layout {
        Layout::Pack=>{let r:CommittedPackGenerationReceipt=serde_json::from_slice(&ack.receipt_raw)?;
            ensure!(bytes(&r)?==ack.receipt_raw&&r.generation==1&&r.pack_count==1&&r.pack_etags.len()==1&&r.entry_count==plan.sources.len()&&
                (2..=8).contains(&r.entry_count)&&r.held_singleton_paths.is_empty()&&r.head.manifest.generation==1&&r.head.valid(),"processor Pack ACK receipt mismatch");},
        Layout::Split=>{let r:CommittedSplitV4Receipt=serde_json::from_slice(&ack.receipt_raw)?;
            ensure!(bytes(&r)?==ack.receipt_raw&&r.generation==1&&plan.sources.len()==1&&r.logical_bytes==ack.candidate.size&&r.logical_blake3==ack.candidate.hash&&
                ack.candidate.relative.rsplit('/').next()==Some(r.logical_name.as_str())&&matches!(r.outcome,WireSplitOutcome::Split{data_parts} if data_parts>=2&&data_parts as usize==r.data_parts_count),"processor Split ACK receipt mismatch");},
    }
    Ok(())
}
fn catalog_digest(db:&Connection)->Result<(u64,String)> {
    let count:i64=db.query_row("SELECT count(*) FROM main.cs_processor_ack_v1",[],|r|r.get(0))?;
    ensure!((0..=MAX_ROWS as i64).contains(&count),"processor catalog row limit");
    let invalid:i64=db.query_row("SELECT count(*) FROM main.cs_processor_ack_v1 WHERE typeof(path)!='text' OR length(CAST(path AS BLOB)) NOT BETWEEN 1 AND 8192 OR typeof(operation)!='text' OR length(CAST(operation AS BLOB))!=64 OR typeof(row_raw)!='blob' OR length(row_raw) NOT BETWEEN 1 AND ?1 OR typeof(row_digest)!='text' OR length(CAST(row_digest AS BLOB))!=64",[MAX_RECORD as i64],|r|r.get(0))?;
    ensure!(invalid==0,"processor catalog row shape");
    let mut q=db.prepare("SELECT path,operation,row_raw,row_digest FROM main.cs_processor_ack_v1 ORDER BY path LIMIT 129")?;
    let mut rows=q.query([])?;let mut h=blake3::Hasher::new();h.update(b"CloudSync/ordinary-direct-processor/catalog-v1\0");
    let mut seen=0u64;
    while let Some(row)=rows.next()?{
        let(path,op,raw,seal):(String,String,Vec<u8>,String)=(row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?);
        checked_raw(&raw,&seal)?;ensure!(valid_digest(&op)&&cloudsync_base::model::valid_path(&path)&&path==path.to_lowercase(),"processor ACK key invalid");
        verify_ack_row(&path,&op,&raw)?;
        h.update(&(path.len() as u64).to_le_bytes());h.update(path.as_bytes());h.update(op.as_bytes());h.update(seal.as_bytes());seen+=1;
    }
    ensure!(seen==count as u64,"processor catalog row count changed");Ok((seen,h.finalize().to_hex().to_string()))
}

fn verify_meta_values(db:&Connection,owner:&[u8],policy:&[u8],split:&[u8],selection:&[u8])->Result<u64>{
    schema(db,false)?;
    ensure!(db.query_row("SELECT count(*) FROM main.cs_processor_meta_v1",[],|r|r.get::<_,i64>(0))?==1,"processor meta row count");
    let generation:i64=db.query_row("SELECT generation FROM main.cs_processor_meta_v1 WHERE slot=1 AND owner_raw=?1 AND owner_digest=?2 AND policy_raw=?3 AND policy_digest=?4 AND split_raw=?5 AND split_digest=?6 AND selection_raw=?7 AND selection_digest=?8 AND typeof(generation)='integer' AND generation BETWEEN 0 AND 128",
        params![owner,hash(owner),policy,hash(policy),split,hash(split),selection,hash(selection)],|r|r.get(0))?;
    Ok(u64::try_from(generation)?)
}
pub(super) struct Catalog {
    grant:Arc<ActiveS3Grant>,physical:PhysicalDb,db:Connection,owner:OwnerSeal,
    policy:Policy,split:LargeFileSplitPolicyV2,selection:Selection,
    owner_raw:Vec<u8>,policy_raw:Vec<u8>,split_raw:Vec<u8>,selection_raw:Vec<u8>,
    // A failed transaction/remote result must discard this connection. Active
    // qualification is fresh-only in this stage; no automatic reopen/retry.
    poisoned:bool,
}
impl Catalog {
    pub(super) fn create(grant:Arc<ActiveS3Grant>,policy:Policy,split:LargeFileSplitPolicyV2,selection:Selection,key_parameters:PublicParameters)->Result<Self>{
        let owner=OwnerSeal::current(&grant,&key_parameters)?;
        ensure!(policy.binding()==grant.binding()&&split.binding()==grant.binding()&&policy.revision()==1&&split.revision()==1,"processor initial policy revision/binding");
        let policy=policy.checked()?;let selection=selection.checked().map_err(|e|anyhow::anyhow!("processor selection: {e:?}"))?;
        let(owner_raw,policy_raw,split_raw,selection_raw)=(bytes(&owner)?,bytes(&policy)?,bytes(&split)?,bytes(&selection)?);
        let path=grant.catalog_state()?.join(LEAF);
        let file=security::create_direct_processor_catalog_child(&path)?;let id=security::locked_id(&file)?;
        let physical=PhysicalDb{path,file,id};physical.verify(&grant)?;
        let mut db=Connection::open_with_flags(&physical.path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
        physical.verify(&grant)?;db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;")?;
        write_tx(&mut db,|tx|{
            schema(tx,true)?;tx.execute_batch(&format!("{META};{PENDING};{ACK};"))?;
            tx.pragma_update(None,"application_id",APP)?;tx.pragma_update(None,"user_version",1i64)?;
            ensure!(tx.execute("INSERT INTO main.cs_processor_meta_v1 VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8,0)",params![&owner_raw,hash(&owner_raw),&policy_raw,hash(&policy_raw),&split_raw,hash(&split_raw),&selection_raw,hash(&selection_raw)])?==1,"processor catalog initial row");
            physical.verify(&grant)?;ensure!(OwnerSeal::current(&grant,&key_parameters)?==owner,"processor owner changed during initialization");Ok(())
        })?;
        physical.file.sync_all()?;
        let out=Self{grant,physical,db,owner,policy,split,selection,owner_raw,policy_raw,split_raw,selection_raw,poisoned:false};
        out.verify_owner()?;out.verify_meta(&out.db)?;ensure!(catalog_digest(&out.db)?.0==0,"processor new catalog not empty");Ok(out)
    }
    fn verify_owner(&self)->Result<()> {
        ensure!(!self.poisoned,"processor catalog connection poisoned; retain all state");
        self.physical.verify(&self.grant)?;ensure!(OwnerSeal::current(&self.grant,&self.owner.key_parameters)?==self.owner,"processor catalog owner changed");Ok(())
    }
    fn verify_meta(&self,db:&Connection)->Result<u64>{
        verify_meta_values(db,&self.owner_raw,&self.policy_raw,&self.split_raw,&self.selection_raw)
    }
    pub(super) fn policy(&self)->&Policy{&self.policy}
    pub(super) fn split(&self)->&LargeFileSplitPolicyV2{&self.split}
    pub(super) fn selection(&self)->&Selection{&self.selection}
    pub(super) fn grant(&self)->&Arc<ActiveS3Grant>{&self.grant}
    pub(super) fn key_parameters(&self)->&PublicParameters{&self.owner.key_parameters}
    pub(super) fn arm<'a>(&'a mut self,layout:Layout,sources:&[&HeldProcessorSource])->Result<Armed<'a>>{
        if layout==Layout::Pack{cloudsync_formats::immutable_pack::require_legacy_pack_mutation(&self.policy)?;}
        self.verify_owner()?;let generation=self.verify_meta(&self.db)?;
        let (rows,seal)=catalog_digest(&self.db)?;
        ensure!(rows as usize + sources.len()<=MAX_ROWS,"processor catalog row limit");
        let n:i64=self.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v1",[],|r|r.get(0))?;
        ensure!(n==0,"processor catalog pending HOLD; no replay");
        ensure!(match layout{Layout::Pack=>(2..=8).contains(&sources.len()),Layout::Split=>sources.len()==1},"processor operation source count");
        let mut candidates=Vec::new();let mut seen=BTreeSet::new();let mut split_setting=None;let mut total=0u64;let first_parent=sources[0].relative().rsplit_once('/').map_or("",|(p,_)|p);
        for s in sources{
            s.verify()?;ensure!(s.relative().len()<=512&&s.physical_id().len()<=64&&valid_digest(s.hash()),"processor source identity budget");total=total.checked_add(s.size()).context("processor operation total")?;ensure!(layout!=Layout::Pack||total<=4*1024*1024,"Pack first batch total exceeds bound");ensure!(s.root()==self.grant.root_path()?&&self.selection.classify(s.relative(),false)==Ok(Scope::Include)&&seen.insert(s.relative().to_lowercase()),"processor source scope/duplicate");
            let effective=self.policy.resolve(self.grant.binding(),s.relative(),true,false)?;
            ensure!(effective.name==NameMode::Plain&&effective.compress==Compression::Off&&!effective.content_crypt&&!effective.self_preview,"first Direct processor route is raw-content only");
            let setting=self.split.resolve(self.grant.binding(),s.relative())?;
            match layout {
                Layout::Pack=>ensure!(effective.pack&&setting==SplitSettingV2::Off,"Pack requires explicit selected Pack policy with split off"),
                Layout::Split=>{ensure!(!effective.pack&&supported_raw_split_config(setting,s.size(),s.relative().rsplit('/').next().context("split leaf")?)?.is_some(),"Split requires supported selected primary split policy over threshold");split_setting=Some(setting);},
            }
            ensure!(self.db.query_row("SELECT count(*) FROM main.cs_processor_ack_v1 WHERE path=?1",[s.relative().to_lowercase()],|r|r.get::<_,i64>(0))?==0,"processor first-addition already has ACK");
            ensure!(layout!=Layout::Pack||s.relative().rsplit_once('/').map_or("",|(p,_)|p)==first_parent,"processor Pack parent mismatch");
            let logical_id=self.grant.repository_id("logical",s.relative())?;
            candidates.push(Candidate{relative:s.relative().to_owned(),source_id:s.physical_id().to_owned(),size:s.size(),hash:s.hash().to_owned(),logical_id});
        }
        let (repository_id,directory_id,parent_id)=match layout{
            Layout::Pack=>(self.grant.repository_id("pack",first_parent)?,Some(self.grant.repository_id("directory",first_parent)?),Some(self.grant.repository_id("parent",first_parent)?)),
            Layout::Split=>(self.grant.repository_id("split",sources[0].relative())?,None,None),
        };
        let mut random=[0u8;32];getrandom::fill(&mut random).map_err(|e|anyhow::anyhow!("processor attempt random: {e}"))?;
        let operation=hash(&random);
        let plan=Plan{operation:operation.clone(),layout,repository_id,directory_id,parent_id,owner_digest:hash(&self.owner_raw),policy_digest:hash(&self.policy_raw),split_digest:hash(&self.split_raw),selection_digest:hash(&self.selection_raw),policy_revision:self.policy.revision(),split_revision:self.split.revision(),split_setting,prior_generation:generation,prior_catalog_digest:seal,sources:candidates};
        let raw=bytes(&plan)?;ensure!(raw.len()<=64*1024,"processor armed plan extent");let digest=hash(&raw);
        // Borrow the exact owned state separately from the SQLite writer.
        let physical=&self.physical;let grant=&self.grant;let owner=&self.owner;
        let (owner_raw,policy_raw,split_raw,selection_raw)=(&self.owner_raw,&self.policy_raw,&self.split_raw,&self.selection_raw);
        let result=write_tx(&mut self.db,|tx|{
            let current=verify_meta_values(tx,owner_raw,policy_raw,split_raw,selection_raw)?;
            ensure!(current==plan.prior_generation&&catalog_digest(tx)?.1==plan.prior_catalog_digest&&tx.query_row("SELECT count(*) FROM main.cs_processor_pending_v1",[],|r|r.get::<_,i64>(0))?==0,"processor arm CAS drift");
            ensure!(tx.execute("INSERT INTO main.cs_processor_pending_v1 VALUES(1,?1,?2,?3,?4,?5)",params![&operation,&raw,&digest,generation,&plan.prior_catalog_digest])?==1,"processor arm insert");
            physical.verify(grant)?;ensure!(OwnerSeal::current(grant,&owner.key_parameters)?==*owner,"processor owner changed during arm");Ok(())
        });
        if let Err(err)=result{self.poisoned=true;return Err(err)}
        let out=Armed{catalog:self,plan,raw,digest};out.verify()?;Ok(out)
    }
}

/// Non-serializable borrow of the concrete durable active owner and exact
/// pending record. The only transport entry accepts this token, not a boolean.
pub(super) struct Armed<'a>{catalog:&'a mut Catalog,plan:Plan,raw:Vec<u8>,digest:String}
impl Armed<'_>{
    pub(super) fn grant(&self)->&Arc<ActiveS3Grant>{self.catalog.grant()}
    pub(super) fn layout(&self)->&Layout{&self.plan.layout}
    pub(super) fn repository_id(&self)->&str{&self.plan.repository_id}
    pub(super) fn directory_id(&self)->Option<&str>{self.plan.directory_id.as_deref()}
    pub(super) fn parent_id(&self)->Option<&str>{self.plan.parent_id.as_deref()}
    pub(super) fn policy_revision(&self)->u64{self.plan.policy_revision}
    pub(super) fn split_setting(&self)->Option<SplitSettingV2>{self.plan.split_setting}
    pub(super) fn sources(&self)->&[Candidate]{&self.plan.sources}
    pub(super) fn plan_digest(&self)->&str{&self.digest}
    pub(super) fn verify(&self)->Result<()> {
        if self.plan.layout==Layout::Pack{cloudsync_formats::immutable_pack::require_legacy_pack_mutation(&self.catalog.policy)?;}
        self.catalog.verify_owner()?;ensure!(self.catalog.verify_meta(&self.catalog.db)?==self.plan.prior_generation&&catalog_digest(&self.catalog.db)?.1==self.plan.prior_catalog_digest,"processor armed prior catalog drift");
        let n:i64=self.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v1",[],|r|r.get(0))?;
        let exact:i64=self.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v1 WHERE slot=1 AND operation=?1 AND plan_raw=?2 AND plan_digest=?3 AND prior_generation=?4 AND prior_catalog_digest=?5",params![&self.plan.operation,&self.raw,&self.digest,self.plan.prior_generation,&self.plan.prior_catalog_digest],|r|r.get(0))?;
        ensure!(n==1&&exact==1&&hash(&self.raw)==self.digest,"processor armed pending drift");Ok(())
    }
    pub(super) fn settle_pack(self,receipt:PackTransportCommit<'_>)->Result<()> {
        ensure!(self.plan.layout==Layout::Pack&&receipt.plan_digest()==self.digest,"Pack receipt not from armed operation");self.settle(bytes(receipt.receipt())?,||receipt.recheck())
    }
    pub(super) fn settle_split(self,receipt:SplitTransportCommit<'_>)->Result<()> {
        ensure!(self.plan.layout==Layout::Split&&receipt.plan_digest()==self.digest,"Split receipt not from armed operation");self.settle(bytes(receipt.receipt())?,||receipt.recheck())
    }
    fn settle(self,receipt_raw:Vec<u8>,recheck:impl Fn()->Result<()>)->Result<()> {
        self.verify()?;recheck()?;let next=self.plan.prior_generation.checked_add(1).context("processor host generation")?;
        let cat=self.catalog;let plan=self.plan; let raw=self.raw; let digest=self.digest;
        let physical=&cat.physical;let grant=&cat.grant;let owner=&cat.owner;
        let(owner_raw,policy_raw,split_raw,selection_raw)=(&cat.owner_raw,&cat.policy_raw,&cat.split_raw,&cat.selection_raw);
        let result=write_tx(&mut cat.db,|tx|{
            ensure!(verify_meta_values(tx,owner_raw,policy_raw,split_raw,selection_raw)?==plan.prior_generation,"processor settle meta CAS drift");let exact:i64=tx.query_row("SELECT count(*) FROM main.cs_processor_pending_v1 WHERE slot=1 AND operation=?1 AND plan_raw=?2 AND plan_digest=?3 AND prior_generation=?4 AND prior_catalog_digest=?5",params![&plan.operation,&raw,&digest,plan.prior_generation,&plan.prior_catalog_digest],|r|r.get(0))?;
            ensure!(exact==1&&catalog_digest(tx)?.1==plan.prior_catalog_digest,"processor settle pending/catalog drift");
            for candidate in &plan.sources{
                let row=Ack{operation:plan.operation.clone(),plan_digest:digest.clone(),plan_raw:raw.clone(),repository_id:plan.repository_id.clone(),layout:plan.layout.clone(),candidate:candidate.clone(),policy_revision:plan.policy_revision,split_revision:plan.split_revision,host_generation:next,receipt_raw:receipt_raw.clone()};
                let row_raw=bytes(&row)?;
                ensure!(tx.execute("INSERT INTO main.cs_processor_ack_v1 VALUES(?1,?2,?3,?4)",params![candidate.relative.to_lowercase(),&plan.operation,&row_raw,hash(&row_raw)])?==1,"processor ACK insert");
            }
            ensure!(tx.execute("UPDATE main.cs_processor_meta_v1 SET generation=?1 WHERE slot=1 AND generation=?2 AND owner_digest=?3 AND policy_digest=?4 AND split_digest=?5 AND selection_digest=?6",params![next,plan.prior_generation,&plan.owner_digest,&plan.policy_digest,&plan.split_digest,&plan.selection_digest])?==1,"processor baseline CAS drift");
            ensure!(tx.execute("DELETE FROM main.cs_processor_pending_v1 WHERE slot=1 AND operation=?1 AND plan_digest=?2 AND plan_raw=?3",params![&plan.operation,&digest,&raw])?==1,"processor pending clear CAS drift");
            physical.verify(grant)?;ensure!(OwnerSeal::current(grant,&owner.key_parameters)?==*owner,"processor owner changed during settlement");recheck()?;Ok(catalog_digest(tx)?.1)
        });
        let after_seal=match result{Ok(seal)=>seal,Err(err)=>{cat.poisoned=true;return Err(err)}};
        if let Err(err)=(||->Result<()>{cat.physical.file.sync_all()?;cat.verify_owner()?;ensure!(cat.verify_meta(&cat.db)?==next&&catalog_digest(&cat.db)?.1==after_seal&&cat.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v1",[],|r|r.get::<_,i64>(0))?==0,"processor final readback changed");recheck()?;Ok(())})(){cat.poisoned=true;return Err(err.context("processor settlement final readback uncertain; inspect, no replay"))}
        Ok(())
    }
}

#[path="direct_processor_catalog_v2.rs"]
pub(crate) mod catalog_v2;
