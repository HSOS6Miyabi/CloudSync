//! Prospective migration-free Direct processor physical-v2 host catalog.
//! Detached child of direct_processor_catalog. It requires the independently
//! implemented E physical-journal issuer tokens; no placeholder authority,
//! no legacy v1 migration/adoption, no provider call or replay is implemented.
//! SQL and the physical journal are separate durable stores. A caller may
//! report complete only after both the exact ACK CAS and its final journal
//! witness exist; an interrupted cross-store boundary is an explicit HOLD.
use super::*;
use crate::direct_s3_catalog_enrollment::{PhysicalWitnessRef,CatalogCreatedWitness,
    SessionPlannedWitness,SessionCreatedWitness,DispatchArmedWitness,PublicationVerifiedWitness,HostAckWitness};
use super::super::direct_processor_dispatch::{HeldProcessorSource,supported_raw_split_config,SplitWireRecipeV2,supported_crypt_split_config,HeldZstdSplitStageV2,ZstdSplitWireRecipeV2};
use std::path::Path;

const LEAF_V2:&str="ordinary-processor-catalog-v2.sqlite";
const APP_V2:i64=0x43535032; // CSP2; no in-place migration from CSP1.
const META_V2:&str="CREATE TABLE cs_processor_meta_v2(slot INTEGER PRIMARY KEY CHECK(slot=1),admission_raw BLOB NOT NULL,admission_digest TEXT NOT NULL,generation INTEGER NOT NULL CHECK(generation>=0),catalog_digest TEXT NOT NULL)";
const PENDING_V2:&str="CREATE TABLE cs_processor_pending_v2(slot INTEGER PRIMARY KEY CHECK(slot=1),operation TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase IN (1,2,3)),plan_raw BLOB NOT NULL,plan_digest TEXT NOT NULL,prior_generation INTEGER NOT NULL CHECK(prior_generation>=0),prior_catalog_digest TEXT NOT NULL,armed_raw BLOB,armed_digest TEXT,dispatch_raw BLOB,dispatch_digest TEXT)";
const ACK_V2:&str="CREATE TABLE cs_processor_ack_v2(path TEXT PRIMARY KEY,operation TEXT NOT NULL,row_raw BLOB NOT NULL,row_digest TEXT NOT NULL) WITHOUT ROWID";

/// Local canonical reference data, NOT an issuer token. The write API below
/// requires actual opaque E journal witnesses, and never accepts this value as
/// authority to create a session or acknowledge a publication.
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct WitnessRef{journal_id:String,sequence:u64,digest:String}
impl WitnessRef{
    fn from_issued(r:&PhysicalWitnessRef)->Result<Self>{
        let out=Self{journal_id:r.journal_id().to_owned(),sequence:r.seq(),digest:r.digest().to_owned()};
        ensure!(physical_id(&out.journal_id)&&out.sequence>0&&valid_digest(&out.digest),"v2 physical witness identity");Ok(out)
    }
    fn follows(&self,prior:&Self)->bool{self.journal_id==prior.journal_id&&prior.sequence.checked_add(1)==Some(self.sequence)}
}
fn physical_id(s:&str)->bool{
    let b=s.as_bytes();b.len()==25&&b[8]==b':'&&b.iter().enumerate().all(|(i,b)|i==8||b.is_ascii_digit()||(b'a'..=b'f').contains(b))
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct AdmissionV2{
    binding:Binding,owner_incarnation:String,remote_epoch:String,root_fid:String,
    catalog_root_fid:String,catalog_marker_fid:String,db_fid:String,
    qualification_prefix_digest:String,catalog_created:WitnessRef,key_parameters:PublicParameters,
    policy:Policy,split:LargeFileSplitPolicyV2,selection:Selection,
}
impl AdmissionV2{
    fn owner_id(&self,kind:&str,logical:&str)->Result<String>{
        ensure!(matches!(kind,"pack"|"split"|"logical"|"directory"|"parent")&&(cloudsync_base::model::valid_path(logical)||logical.is_empty()&&matches!(kind,"pack"|"directory"|"parent")),"v2 exact logical scope required");
        Ok(hash(&serde_json::to_vec(&(self.owner_incarnation.as_str(),self.remote_epoch.as_str(),kind,logical))?))
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanV2{
    operation:String,layout:Layout,logical_scope:String,repository_id:String,expected_session_name:String,
    admission_digest:String,catalog_created:WitnessRef,prior_complete:WitnessRef,
    prior_generation:u64,prior_catalog_digest:String,policy_revision:u64,split_revision:u64,
    directory_id:Option<String>,parent_id:Option<String>,split_setting:Option<SplitSettingV2>,sources:Vec<Candidate>,
    // Raw v2 canonical bytes remain identical. An older raw-only reader must
    // refuse this explicit new recipe, never reinterpret it as raw content.
    #[serde(default,skip_serializing_if="Option::is_none")]
    crypt_split:Option<SplitWireRecipeV2>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    zstd_split:Option<ZstdSplitWireRecipeV2>,
    /// Explicitly new authenticated combined Pack envelope. Never infer
    /// this from a legacy path-derived candidate or an existing remote head.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pack_reference_schema:Option<u32>,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ArmedBindingV2{planned:WitnessRef,created:WitnessRef,session_fid:String,session_name:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PhysicalFileSeal{relative_path:String,fid:String,bytes:u64,digest:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchBindingV2{witness:WitnessRef,session_fid:String,intent_relative_path:String,intent_fid:String,intent_bytes:u64,intent_digest:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicationBindingV2{
    verified:WitnessRef,session_fid:String,baseline_fid:String,baseline_digest:String,
    receipt_digest:String,receipt_files:Vec<PhysicalFileSeal>,
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct AckV2{operation:String,host_generation:u64,candidate:Candidate,plan_raw:Vec<u8>,plan_digest:String,
    armed:ArmedBindingV2,dispatch:DispatchBindingV2,publication:PublicationBindingV2,receipt_raw:Vec<u8>}

fn schema_v2(db:&Connection,fresh:bool)->Result<()> {
    let count:i64=db.query_row("SELECT count(*) FROM main.sqlite_schema",[],|r|r.get(0))?;
    let temp:i64=db.query_row("SELECT count(*) FROM sqlite_temp_master",[],|r|r.get(0))?;
    let attached:i64=db.query_row("SELECT count(*) FROM pragma_database_list WHERE name NOT IN ('main','temp')",[],|r|r.get(0))?;
    ensure!(temp==0&&attached==0,"v2 foreign schema");
    if fresh{ensure!(count==0,"v2 refuses database adoption");return Ok(())}
    ensure!(count==3,"v2 exact schema count");
    for (name,ddl) in [("cs_processor_meta_v2",META_V2),("cs_processor_pending_v2",PENDING_V2),("cs_processor_ack_v2",ACK_V2)]{
        ensure!(db.query_row("SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name=?1 AND tbl_name=?1 AND sql=?2",params![name,ddl],|r|r.get::<_,i64>(0))?==1,"v2 catalog schema drift");
    }
    ensure!(db.query_row("PRAGMA application_id",[],|r|r.get::<_,i64>(0))?==APP_V2&&db.query_row("PRAGMA user_version",[],|r|r.get::<_,i64>(0))?==2,"v2 catalog role/version drift");Ok(())
}
fn rowset_digest(db:&Connection)->Result<(usize,String)> {
    let n:i64=db.query_row("SELECT count(*) FROM main.cs_processor_ack_v2",[],|r|r.get(0))?;
    ensure!((0..=MAX_ROWS as i64).contains(&n),"v2 catalog row count");
    ensure!(db.query_row("SELECT count(*) FROM main.cs_processor_ack_v2 WHERE typeof(path)!='text' OR length(CAST(path AS BLOB)) NOT BETWEEN 1 AND 512 OR typeof(operation)!='text' OR length(CAST(operation AS BLOB))!=64 OR typeof(row_raw)!='blob' OR length(row_raw) NOT BETWEEN 1 AND ?1 OR typeof(row_digest)!='text' OR length(CAST(row_digest AS BLOB))!=64",[MAX_RECORD as i64],|r|r.get::<_,i64>(0))?==0,"v2 catalog row type/extent");
    let mut h=blake3::Hasher::new();h.update(b"CloudSync/ordinary-direct-processor/catalog-v2\0");
    let mut q=db.prepare("SELECT path,operation,row_raw,row_digest FROM main.cs_processor_ack_v2 ORDER BY path LIMIT 129")?;let mut rows=q.query([])?;let mut count=0;
    while let Some(r)=rows.next()?{
        let(path,op,raw,seal):(String,String,Vec<u8>,String)=(r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?);
        checked_raw(&raw,&seal)?;
        let a:AckV2=serde_json::from_slice(&raw)?;ensure!(bytes(&a)?==raw&&a.operation==op&&valid_digest(&op)&&a.candidate.relative.to_lowercase()==path&&cloudsync_base::model::valid_path(&path),"v2 ACK canonical key");
        checked_raw(&a.plan_raw,&a.plan_digest)?;ensure!(a.plan_raw.len()<=64*1024&&a.receipt_raw.len()<=128*1024&&!a.receipt_raw.is_empty()&&hash(&a.receipt_raw)==a.publication.receipt_digest,"v2 ACK plan/receipt pin");
        let p:PlanV2=serde_json::from_slice(&a.plan_raw)?;
        ensure!(bytes(&p)?==a.plan_raw&&p.operation==op&&p.prior_generation.checked_add(1)==Some(a.host_generation)&&p.sources.iter().filter(|c|*c==&a.candidate).count()==1&&
            a.armed.planned.follows(&p.prior_complete)&&a.armed.created.follows(&a.armed.planned)&&a.dispatch.witness.follows(&a.armed.created)&&a.publication.verified.follows(&a.dispatch.witness)&&a.dispatch.session_fid==a.armed.session_fid&&a.publication.session_fid==a.armed.session_fid&&physical_id(&a.dispatch.intent_fid)&&valid_digest(&a.dispatch.intent_digest)&&a.dispatch.intent_bytes>0,
            "v2 ACK crosslink mismatch");
        verify_receipt_shape(&p,&a.receipt_raw)?;verify_physical_receipt_files(&p,&a.dispatch,&a.publication)?;
        h.update(&(path.len() as u64).to_le_bytes());h.update(path.as_bytes());h.update(op.as_bytes());h.update(seal.as_bytes());count+=1;
    }
    ensure!(count==n as usize,"v2 catalog row census changed");Ok((count,h.finalize().to_hex().to_string()))
}
fn verify_receipt_shape(plan:&PlanV2,raw:&[u8])->Result<()> {
    match plan.layout {
        Layout::Pack=>{let r:CommittedPackGenerationReceipt=serde_json::from_slice(raw)?;
            ensure!(plan.pack_reference_schema.is_none_or(|v|v==2)&&r.reference_schema==plan.pack_reference_schema&&plan.crypt_split.is_none()&&plan.zstd_split.is_none()&&bytes(&r)?==raw&&r.generation==1&&r.head.valid()&&r.pack_count==1&&r.pack_etags.len()==1&&r.entry_count==plan.sources.len()&&(2..=8).contains(&r.entry_count)&&r.held_singleton_paths.is_empty(),"v2 Pack exact receipt shape");},
        Layout::Split=>{let r:CommittedSplitV4Receipt=serde_json::from_slice(raw)?;
            let c=plan.sources.first().context("v2 Split candidate")?;
            let setting=plan.split_setting.context("v2 Split setting absent")?;
            let SplitSettingV2::Configured{part_bytes,..}=setting else{anyhow::bail!("v2 Split setting absent")};
            ensure!(part_bytes>0,"v2 Split part zero");let leaf=c.relative.rsplit('/').next().context("v2 Split leaf")?;
            ensure!(!(plan.crypt_split.is_some()&&plan.zstd_split.is_some()),"v2 mixed Split recipes refused");
            let wire_bytes=if let Some(recipe)=&plan.crypt_split{recipe.validate_for(setting,c.size,leaf)?;recipe.wire_bytes()}
                else if let Some(recipe)=&plan.zstd_split{recipe.validate_for(setting,c.size,leaf)?;recipe.wire_bytes()}else{c.size};
            let expected=1+(wire_bytes.checked_sub(1).context("v2 Split wire size zero")?)/part_bytes;
            ensure!(plan.pack_reference_schema.is_none()&&bytes(&r)?==raw&&plan.sources.len()==1&&r.generation==1&&r.logical_bytes==c.size&&r.logical_blake3==c.hash&&r.wire_bytes==wire_bytes&&r.sidecar_present==plan.zstd_split.is_some()&&r.logical_name==c.relative.rsplit('/').next().context("v2 Split leaf")?&&r.envelope_seal.valid()&&matches!(r.outcome,WireSplitOutcome::Split{data_parts} if u64::from(data_parts)==expected&&data_parts as usize==r.data_parts_count&&data_parts>=2),"v2 Split exact primary receipt shape");},
    }
    Ok(())
}
fn verify_physical_receipt_files(plan:&PlanV2,dispatch:&DispatchBindingV2,publication:&PublicationBindingV2)->Result<()>{
    const PACK:&[&str]=&["active-pack-body-receipt.json","active-manifest-receipt.json","active-head-dispatched.marker","active-head-receipt.json","latest-baseline.json"];
    const SPLIT:&[&str]=&["active-split-intent.json","active-split-parts-receipt.json","active-split-head-receipt.json","latest-split-baseline.json"];
    let(role,leaves,cold)=match plan.layout{Layout::Pack=>("s3-data-pack-journal",PACK,false),Layout::Split=>("s3-data-split-journal",SPLIT,true)};
    ensure!(dispatch.intent_relative_path==format!("{role}/v2-dispatch-intent.json")&&physical_id(&dispatch.intent_fid)
        &&valid_digest(&dispatch.intent_digest)&&(1..=1024*1024).contains(&dispatch.intent_bytes)
        &&publication.receipt_files.len()==leaves.len()+usize::from(cold),"v2 exact physical P6 receipt roles");
    let mut fids=BTreeSet::from([dispatch.intent_fid.as_str()]);
    for (leaf,f) in leaves.iter().zip(&publication.receipt_files){
        ensure!(f.relative_path==format!("{role}/{leaf}")&&physical_id(&f.fid)&&valid_digest(&f.digest)
            &&(1..=1024*1024).contains(&f.bytes)&&fids.insert(&f.fid),"v2 physical P6 receipt identity/extent/role");
    }
    let baseline=&publication.receipt_files[leaves.len()-1];
    ensure!(baseline.fid==publication.baseline_fid&&baseline.digest==publication.baseline_digest,"v2 exact physical baseline role mismatch");
    if cold{
        ensure!(plan.sources.len()==1,"v2 cold output source count");let c=&plan.sources[0];let f=&publication.receipt_files[leaves.len()];
        ensure!(f.relative_path=="ordinary-processor-cold.bin"&&physical_id(&f.fid)&&valid_digest(&f.digest)
            &&f.fid!=c.source_id&&fids.insert(&f.fid)&&f.bytes==c.size&&f.digest==c.hash&&(1..=1024*1024*1024).contains(&f.bytes),
            "v2 physical Split cold output candidate mismatch");
    }
    Ok(())
}
fn require_pack_plan_policy(policy:&Policy,schema:Option<u32>)->Result<()>{
 match schema{
  None=>cloudsync_formats::immutable_pack::require_legacy_pack_mutation(policy),
  Some(2)=>{
   // Actual selected reference enrollment is explicit, not inferred from
   // provider defaults. New source plans retain the random IDs in PREPARED.
   ensure!(policy.recycle_strategy()==cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash,"new Pack reference format requires explicit owned policy selection");Ok(())
  },
  _=>anyhow::bail!("unknown Pack reference manifest schema"),
 }
}
fn prior_source_census(db:&Connection)->Result<(BTreeSet<String>,BTreeSet<String>,u64)> {
    // Same locked connection and already verified rowset; bound SQL before
    // extracting bounded ACK rows. The future cold chain also checks groups.
    let _=rowset_digest(db)?;let mut q=db.prepare("SELECT row_raw FROM main.cs_processor_ack_v2 LIMIT 129")?;let mut rows=q.query([])?;
    let(mut physical,mut logical,mut total)=(BTreeSet::new(),BTreeSet::new(),0u64);
    while let Some(row)=rows.next()?{let raw:Vec<u8>=row.get(0)?;let a:AckV2=serde_json::from_slice(&raw)?;
        ensure!(physical.insert(a.candidate.source_id)&&logical.insert(a.candidate.logical_id),"v2 repeated prior physical/logical source");
        total=total.checked_add(a.candidate.size).context("v2 prior source total")?;ensure!(total<=2*1024*1024*1024,"v2 prior pass byte limit");}
    Ok((physical,logical,total))
}
fn meta_v2(db:&Connection,admission_raw:&[u8],admission_digest:&str)->Result<(u64,String,usize)>{
    schema_v2(db,false)?;ensure!(db.query_row("SELECT count(*) FROM main.cs_processor_meta_v2",[],|r|r.get::<_,i64>(0))?==1,"v2 meta count");
    let(g,seal):(u64,String)=db.query_row("SELECT generation,catalog_digest FROM main.cs_processor_meta_v2 WHERE slot=1 AND admission_raw=?1 AND admission_digest=?2 AND typeof(generation)='integer' AND generation BETWEEN 0 AND 16 AND typeof(catalog_digest)='text' AND length(CAST(catalog_digest AS BLOB))=64",params![admission_raw,admission_digest],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let(count,actual)=rowset_digest(db)?;ensure!(actual==seal,"v2 catalog digest drift");Ok((g,seal,count))
}

struct DbV2 {path:PathBuf,file:File,id:String}
impl DbV2 {
    fn verify(&self,w:&CatalogCreatedWitness,id:&AdmissionV2)->Result<()> {
        w.verify_current()?;
        ensure!(self.path==w.db_path()&&self.path.file_name().and_then(|s|s.to_str())==Some(LEAF_V2)&&self.id==w.db_fid()&&self.id==id.db_fid&&WitnessRef::from_issued(w.reference())?==id.catalog_created,"v2 catalog physical witness changed");
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::locked_id(&self.file)?==self.id&&security::identity(&self.path,false)?==self.id,"v2 catalog DB identity changed");
        for suffix in ["-wal","-shm"]{
            match fs::symlink_metadata(self.path.with_file_name(format!("{LEAF_V2}{suffix}"))){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>(),_=>anyhow::bail!("v2 catalog unexpected sidecar")}
        }
        Ok(())
    }
}
pub(crate) struct CatalogV2<'w>{
    created:&'w CatalogCreatedWitness,physical:DbV2,db:Connection,admission:AdmissionV2,admission_raw:Vec<u8>,admission_digest:String,
    completed:Vec<HostAckWitness>,poisoned:bool,
}
impl<'w> CatalogV2<'w>{
    /// E has already CREATE_NEW'd the private DB, retained the actual FID and
    /// appended its physical witness. This initializes only that zero-byte DB.
    pub(crate) fn initialize(created:&'w CatalogCreatedWitness,file:File,policy:Policy,split:LargeFileSplitPolicyV2,selection:Selection,key_parameters:PublicParameters)->Result<Self>{
        crate::direct::direct_processor_dispatch::require_fixed_native_v2_checksum_off(&split)?;
        created.verify_current()?;ensure!(file.metadata()?.len()==0,"v2 refuses existing DB content");
        let db_id=security::locked_id(&file)?;ensure!(db_id==created.db_fid()&&physical_id(&db_id),"v2 DB created witness mismatch");
        let selection=selection.checked().map_err(|e|anyhow::anyhow!("v2 selection: {e:?}"))?;
        let admission=AdmissionV2{binding:created.binding().clone(),owner_incarnation:created.owner_incarnation().to_owned(),remote_epoch:created.remote_epoch().to_owned(),root_fid:created.root_fid().to_owned(),catalog_root_fid:created.catalog_root_fid().to_owned(),catalog_marker_fid:created.catalog_marker_fid().to_owned(),db_fid:db_id.clone(),qualification_prefix_digest:created.qualification_prefix_digest().to_owned(),catalog_created:WitnessRef::from_issued(created.reference())?,key_parameters,policy:policy.checked()?,split,selection};
        ensure!(admission.policy.binding()==&admission.binding&&admission.split.binding()==&admission.binding&&admission.policy.revision()==1&&admission.split.revision()==1&&
            valid_digest(&admission.owner_incarnation)&&valid_digest(&admission.remote_epoch)&&valid_digest(&admission.qualification_prefix_digest)&&[&admission.root_fid,&admission.catalog_root_fid,&admission.catalog_marker_fid].into_iter().all(|s|physical_id(s))&&admission.key_parameters.scheme==1&&admission.key_parameters.key_version==1&&admission.key_parameters.salt!=[0;32],"v2 initial admission mismatch");
        ensure!(admission.catalog_created.sequence==2,"v2 catalog-created witness phase mismatch");
        created.verify_admission(&admission.policy,&admission.split,&admission.selection,&admission.key_parameters)?;
        let admission_raw=bytes(&admission)?;let admission_digest=hash(&admission_raw);
        let physical=DbV2{path:created.db_path().to_owned(),file,id:db_id};physical.verify(created,&admission)?;
        let mut db=Connection::open_with_flags(&physical.path,OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NO_MUTEX)?;physical.verify(created,&admission)?;
        db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;PRAGMA trusted_schema=OFF;")?;
        write_tx(&mut db,|tx|{schema_v2(tx,true)?;tx.execute_batch(&format!("{META_V2};{PENDING_V2};{ACK_V2};"))?;tx.pragma_update(None,"application_id",APP_V2)?;tx.pragma_update(None,"user_version",2i64)?;
            let seal=rowset_digest(tx)?.1;ensure!(tx.execute("INSERT INTO main.cs_processor_meta_v2 VALUES(1,?1,?2,0,?3)",params![&admission_raw,&admission_digest,seal])?==1,"v2 initial meta row");physical.verify(created,&admission)?;Ok(())})?;
        let out=Self{created,physical,db,admission,admission_raw,admission_digest,completed:Vec::new(),poisoned:false};out.physical.file.sync_all()?;out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<(u64,String,usize)>{
        ensure!(!self.poisoned,"v2 uncertain catalog connection; HOLD");self.physical.verify(self.created,&self.admission)?;
        meta_v2(&self.db,&self.admission_raw,&self.admission_digest)
    }
    fn verify_completed_prefix(&self)->Result<WitnessRef>{
        ensure!(self.completed.len()<=16,"v2 retained completed host witness bound");
        let mut prior=self.admission.catalog_created.clone();
        for (i,w) in self.completed.iter().enumerate(){
            w.verify_current()?;let r=WitnessRef::from_issued(w.reference())?;
            ensure!(w.host_generation()==i as u64+1&&r.journal_id==prior.journal_id&&prior.sequence.checked_add(5)==Some(r.sequence),
                "v2 retained prior host witness sequence changed; HOLD");prior=r;
        }Ok(prior)
    }
    fn require_complete(&self,g:u64,seal:&str)->Result<WitnessRef>{
        ensure!(self.completed.len() as u64==g,"v2 prior SQL ACK has no complete retained physical witness set; HOLD");
        let prior=self.verify_completed_prefix()?;
        if let Some(last)=self.completed.last(){ensure!(last.catalog_digest()==seal,"v2 prior committed host witness changed");}
        Ok(prior)
    }
    pub(in crate::direct) fn verify_finished_pass(&self)->Result<(u64,usize,String)>{
        let(g,seal,count)=self.verify()?;self.require_complete(g,&seal)?;
        ensure!(g>0&&self.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2",[],|r|r.get::<_,i64>(0))?==0,"v2 pass incomplete; HOLD");
        Ok((g,count,seal))
    }
    /// The PREPARED row is flushed before the physical session-planned record
    /// or session CREATE_NEW. Any interruption leaves a durable HOLD.
    pub(crate) fn prepare<'a>(&'a mut self,layout:Layout,sources:&[&HeldProcessorSource])->Result<PreparedV2<'a,'w>>{
        self.prepare_scoped(layout,sources,false,None,false)
    }
    pub(in crate::direct) fn prepare_crypt_split<'a>(&'a mut self,source:&HeldProcessorSource)->Result<PreparedV2<'a,'w>>{
        self.prepare_scoped(Layout::Split,&[source],true,None,false)
    }
    pub(in crate::direct) fn prepare_zstd_split<'a>(&'a mut self,source:&HeldProcessorSource,stage:&HeldZstdSplitStageV2<'_>)->Result<PreparedV2<'a,'w>>{
        stage.verify_held_source(source)?;self.prepare_scoped(Layout::Split,&[source],false,Some(stage),false)
    }
    /// Caller expressly chooses a new reference-format repository. Existing
    /// catalog rows or remote heads are never migrated by this method.
    pub(in crate::direct) fn prepare_initial_reference_pack<'a>(&'a mut self,sources:&[&HeldProcessorSource])->Result<PreparedV2<'a,'w>>{
        self.prepare_scoped(Layout::Pack,sources,false,None,true)
    }
    fn prepare_scoped<'a>(&'a mut self,layout:Layout,sources:&[&HeldProcessorSource],crypt:bool,zstd:Option<&HeldZstdSplitStageV2<'_>>,reference:bool)->Result<PreparedV2<'a,'w>>{
        // Before PREPARED, source hashing/recheck or physical session creation.
        ensure!(!reference||layout==Layout::Pack,"reference format applies only to new Pack");
        if layout==Layout::Pack{require_pack_plan_policy(&self.admission.policy,reference.then_some(2))?;}
        ensure!(!(crypt&&zstd.is_some())&&(!crypt&&zstd.is_none()||layout==Layout::Split),"v2 explicit transform is Split only");
        let(g,seal,count)=self.verify()?;let prior_complete=self.require_complete(g,&seal)?;
        ensure!(g<16&&count+sources.len()<=MAX_ROWS&&match layout{Layout::Pack=>(2..=8).contains(&sources.len()),Layout::Split=>sources.len()==1},"v2 first-pass operation bound");
        ensure!(self.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2",[],|r|r.get::<_,i64>(0))?==0,"v2 unresolved PREPARED/ARMED; HOLD");
        let parent=sources[0].relative().rsplit_once('/').map_or("",|(p,_)|p);let mut candidates=Vec::new();let mut paths=BTreeSet::new();let(mut fids,mut logical_ids,mut pass_total)=prior_source_census(&self.db)?;let mut total=0u64;let mut split_setting=None;let mut crypt_split=None;let mut zstd_split=None;
        for s in sources{
            s.verify()?;ensure!(s.root()==self.created.root_path()&&s.relative().len()<=512&&paths.insert(s.relative().to_lowercase())&&fids.insert(s.physical_id().to_owned())&&physical_id(s.physical_id())&&valid_digest(s.hash())&&self.admission.selection.classify(s.relative(),false)==Ok(Scope::Include),"v2 selected held source mismatch");
            ensure!(self.db.query_row("SELECT count(*) FROM main.cs_processor_ack_v2 WHERE path=?1",[s.relative().to_lowercase()],|r|r.get::<_,i64>(0))?==0,"v2 refuses prior path ACK");
            let e=self.admission.policy.resolve(&self.admission.binding,s.relative(),true,crypt)?;let setting=self.admission.split.resolve(&self.admission.binding,s.relative())?;
            ensure!(e.name==NameMode::Plain&&e.compress==(if zstd.is_some(){Compression::Zstd}else{Compression::Off})&&e.content_crypt==crypt&&!e.self_preview,"v2 initial explicit content recipe policy mismatch");
            total=total.checked_add(s.size()).context("v2 source total")?;pass_total=pass_total.checked_add(s.size()).context("v2 pass total")?;ensure!(pass_total<=2*1024*1024*1024,"v2 pass byte limit");
            match layout{Layout::Pack=>ensure!(e.pack&&setting==SplitSettingV2::Off&&s.relative().rsplit_once('/').map_or("",|(p,_)|p)==parent&&total<=4*1024*1024,"v2 Pack policy/group mismatch"),Layout::Split=>{ensure!(!e.pack,"v2 Split Pack overlap");let leaf=s.relative().rsplit('/').next().context("split leaf")?;
                if crypt {let(recipe,_)=supported_crypt_split_config(setting,s.size(),leaf)?.context("v2 unsupported crypt primary split")?;crypt_split=Some(recipe);}
                else if let Some(stage)=zstd{stage.verify_held_source(s)?;stage.recipe().validate_for(setting,s.size(),leaf)?;zstd_split=Some(stage.recipe().clone());}
                else{ensure!(supported_raw_split_config(setting,s.size(),leaf)?.is_some(),"v2 unsupported raw primary split");}
                split_setting=Some(setting);}}
            let logical_id=if reference{let mut allocated=[0u8;32];getrandom::fill(&mut allocated).map_err(|e|anyhow::anyhow!("allocate stable Pack ID: {e}"))?;ensure!(allocated!=[0;32],"empty stable Pack ID");hex::encode(allocated)}else{self.admission.owner_id("logical",s.relative())?};ensure!(logical_ids.insert(logical_id.clone()),"v2 duplicate logical source");candidates.push(Candidate{relative:s.relative().to_owned(),source_id:s.physical_id().to_owned(),size:s.size(),hash:s.hash().to_owned(),logical_id});
        }
        let(kind,logical,directory_id,parent_id)=match layout{Layout::Pack=>("pack",parent,Some(self.admission.owner_id("directory",parent)?),Some(self.admission.owner_id("parent",parent)?)),Layout::Split=>("split",sources[0].relative(),None,None)};
        let repo=self.admission.owner_id(kind,logical)?;let mut random=[0u8;32];getrandom::fill(&mut random).map_err(|e|anyhow::anyhow!("v2 random: {e}"))?;
        let plan=PlanV2{operation:hash(&random),layout,logical_scope:logical.to_owned(),expected_session_name:format!("session-{kind}-{repo}"),repository_id:repo,admission_digest:self.admission_digest.clone(),catalog_created:self.admission.catalog_created.clone(),prior_complete,prior_generation:g,prior_catalog_digest:seal,policy_revision:1,split_revision:1,directory_id,parent_id,split_setting,sources:candidates,crypt_split,zstd_split,pack_reference_schema:reference.then_some(2)};
        let raw=bytes(&plan)?;ensure!(raw.len()<=64*1024,"v2 plan extent");let digest=hash(&raw);
        let physical=&self.physical;let created=self.created;let admission=&self.admission;let admission_raw=&self.admission_raw;let admission_digest=&self.admission_digest;
        if let Some(stage)=zstd{stage.verify()?;}
        let result=write_tx(&mut self.db,|tx|{let(current,seal,_)=meta_v2(tx,admission_raw,admission_digest)?;ensure!(current==plan.prior_generation&&seal==plan.prior_catalog_digest&&tx.query_row("SELECT count(*) FROM main.cs_processor_pending_v2",[],|r|r.get::<_,i64>(0))?==0,"v2 PREPARED CAS drift");
            ensure!(tx.execute("INSERT INTO main.cs_processor_pending_v2 VALUES(1,?1,1,?2,?3,?4,?5,NULL,NULL,NULL,NULL)",params![&plan.operation,&raw,&digest,plan.prior_generation,&plan.prior_catalog_digest])?==1,"v2 PREPARED insert");physical.verify(created,admission)?;Ok(())});
        if let Err(e)=result{self.poisoned=true;return Err(e)}
        let out=PreparedV2{catalog:self,plan,raw,digest};out.verify_prepared()?;Ok(out)
    }
}

pub(crate) struct PreparedV2<'a,'w>{catalog:&'a mut CatalogV2<'w>,plan:PlanV2,raw:Vec<u8>,digest:String}
impl<'a,'w> PreparedV2<'a,'w>{
    pub(crate) fn operation(&self)->&str{&self.plan.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.digest}
    pub(crate) fn repository_id(&self)->&str{&self.plan.repository_id}
    pub(crate) fn logical_scope(&self)->&str{&self.plan.logical_scope}
    pub(crate) fn session_name(&self)->&str{&self.plan.expected_session_name}
    pub(crate) fn kind(&self)->&'static str{match self.plan.layout{Layout::Pack=>"pack",Layout::Split=>"split"}}
    pub(crate) fn catalog_created_witness(&self)->&CatalogCreatedWitness{self.catalog.created}
    pub(crate) fn prior_complete_reference(&self)->(&str,u64,&str){let r=&self.plan.prior_complete;(&r.journal_id,r.sequence,&r.digest)}
    pub(crate) fn verify_prepared(&self)->Result<()> {
        if self.plan.layout==Layout::Pack{require_pack_plan_policy(&self.catalog.admission.policy,self.plan.pack_reference_schema)?;}
        let(g,seal,_)=self.catalog.verify()?;ensure!(g==self.plan.prior_generation&&seal==self.plan.prior_catalog_digest&&hash(&self.raw)==self.digest,"v2 prepared prior drift");
        let n:i64=self.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2 WHERE slot=1 AND operation=?1 AND phase=1 AND plan_raw=?2 AND plan_digest=?3 AND prior_generation=?4 AND prior_catalog_digest=?5 AND armed_raw IS NULL AND armed_digest IS NULL AND dispatch_raw IS NULL AND dispatch_digest IS NULL",params![&self.plan.operation,&self.raw,&self.digest,self.plan.prior_generation,&self.plan.prior_catalog_digest],|r|r.get(0))?;
        ensure!(n==1,"v2 PREPARED record drift");Ok(())
    }
    /// Only opaque E planned/created witnesses can attach the actual session
    /// FID. Deserialized WitnessRef data never arms a transport.
    pub(crate) fn arm_session<'s>(self,planned:&'s SessionPlannedWitness,created:&'s SessionCreatedWitness)->Result<ArmedV2<'a,'w,'s>>{
        self.verify_prepared()?;planned.verify_current()?;created.verify_current()?;
        ensure!(planned.operation()==self.operation()&&created.operation()==self.operation()&&planned.plan_digest()==self.plan_digest()&&created.plan_digest()==self.plan_digest()&&planned.repository_id()==self.repository_id()&&created.repository_id()==self.repository_id()&&planned.kind()==self.kind()&&created.kind()==self.kind()&&planned.logical()==self.logical_scope()&&created.logical()==self.logical_scope(),"v2 session witness scope mismatch");
        let p=WitnessRef::from_issued(planned.reference())?;let c=WitnessRef::from_issued(created.reference())?;
        ensure!(p.follows(&self.plan.prior_complete)&&c.follows(&p)&&physical_id(created.session_fid())&&created.session_path()==self.catalog.physical.path.parent().context("v2 catalog parent")?.join(self.session_name()),"v2 physical session chain/path mismatch");
        let binding=ArmedBindingV2{planned:p,created:c,session_fid:created.session_fid().to_owned(),session_name:self.session_name().to_owned()};let raw=bytes(&binding)?;let seal=hash(&raw);
        let cat=self.catalog;let physical=&cat.physical;let db_created=cat.created;let admission=&cat.admission;let admission_raw=&cat.admission_raw;let admission_digest=&cat.admission_digest;let plan=self.plan;let plan_raw=self.raw;let plan_digest=self.digest;
        let result=write_tx(&mut cat.db,|tx|{let(g,h,_)=meta_v2(tx,admission_raw,admission_digest)?;ensure!(g==plan.prior_generation&&h==plan.prior_catalog_digest,"v2 arm prior catalog drift");
            ensure!(tx.execute("UPDATE main.cs_processor_pending_v2 SET phase=2,armed_raw=?1,armed_digest=?2 WHERE slot=1 AND operation=?3 AND phase=1 AND plan_raw=?4 AND plan_digest=?5 AND prior_generation=?6 AND prior_catalog_digest=?7 AND armed_raw IS NULL AND armed_digest IS NULL AND dispatch_raw IS NULL AND dispatch_digest IS NULL",params![&raw,&seal,&plan.operation,&plan_raw,&plan_digest,plan.prior_generation,&plan.prior_catalog_digest])?==1,"v2 PREPARED→ARMED CAS drift");
            planned.verify_current()?;created.verify_current()?;physical.verify(db_created,admission)?;Ok(())});
        if let Err(e)=result{cat.poisoned=true;return Err(e)}
        let out=ArmedV2{catalog:cat,plan,plan_raw,plan_digest,binding,armed_raw:raw,armed_digest:seal,planned,created};out.verify()?;Ok(out)
    }
}
pub(crate) struct ArmedV2<'a,'w,'s>{catalog:&'a mut CatalogV2<'w>,plan:PlanV2,plan_raw:Vec<u8>,plan_digest:String,binding:ArmedBindingV2,armed_raw:Vec<u8>,armed_digest:String,planned:&'s SessionPlannedWitness,created:&'s SessionCreatedWitness}
impl<'a,'w,'s> ArmedV2<'a,'w,'s>{
    pub(crate) fn operation(&self)->&str{&self.plan.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.plan_digest}
    pub(crate) fn created_witness(&self)->&SessionCreatedWitness{self.created}
    pub(in crate::direct) fn verify_held_sources(&self,sources:&[&HeldProcessorSource])->Result<()>{
        self.verify()?;ensure!(sources.len()==self.plan.sources.len(),"v2 exact source census");
        let mut seen=BTreeSet::new();
        for source in sources{source.verify()?;let candidate=self.plan.sources.iter().find(|c|c.relative==source.relative()).context("v2 source absent from exact plan")?;
            ensure!(candidate.source_is(source)&&source.root()==self.catalog.created.root_path()&&seen.insert(source.relative().to_lowercase()),"v2 held source differs from exact plan");}
        Ok(())
    }
    pub(in crate::direct) fn pack_input_identity(&self,relative:&str)->Result<(&str,&str,&str,u64)>{
        ensure!(self.plan.layout==Layout::Pack,"v2 Pack plan role");
        let c=self.plan.sources.iter().find(|c|c.relative==relative).context("v2 Pack candidate missing")?;
        Ok((self.plan.directory_id.as_deref().context("v2 Pack directory missing")?,self.plan.parent_id.as_deref().context("v2 Pack parent missing")?,&c.logical_id,self.plan.policy_revision))
    }
    pub(crate) fn split_setting(&self)->Option<SplitSettingV2>{self.plan.split_setting}
    pub(crate) fn crypt_split_recipe(&self)->Option<&SplitWireRecipeV2>{self.plan.crypt_split.as_ref()}
    pub(crate) fn zstd_split_recipe(&self)->Option<&ZstdSplitWireRecipeV2>{self.plan.zstd_split.as_ref()}
    pub(crate) fn content_key_parameters(&self)->&PublicParameters{&self.catalog.admission.key_parameters}
    pub(crate) fn content_binding(&self)->&Binding{&self.catalog.admission.binding}
    pub(crate) fn pack_reference_schema(&self)->Option<u32>{self.plan.pack_reference_schema}
    pub(crate) fn verify_pack_inputs(&self,inputs:&[crate::remote_store::direct_s3_pack_split::LogicalPackInput])->Result<()>{
        self.verify()?;ensure!(self.plan.layout==Layout::Pack&&inputs.len()==self.plan.sources.len(),"v2 exact Pack inputs count");
        let mut seen=BTreeSet::new();
        for i in inputs{
            let c=self.plan.sources.iter().find(|c|c.relative==i.relative_path).context("v2 Pack input not in durable plan")?;
            ensure!(seen.insert(i.relative_path.to_lowercase())&&i.logical_id==c.logical_id&&i.bytes.len() as u64==c.size&&hash(&i.bytes)==c.hash
                &&self.plan.directory_id.as_deref()==Some(i.directory_id.as_str())&&self.plan.parent_id.as_deref()==Some(i.parent_id.as_str())
                &&i.logical_revision==1&&i.policy_revision==self.plan.policy_revision,"v2 Pack input differs from exact durable candidate");
        }Ok(())
    }
    pub(crate) fn verify_split_input(&self,source:&Path,leaf:&str,mode:&cloudsync_formats::large_file_streaming_chunk::LargeSplitMode)->Result<()>{
        self.verify()?;ensure!(self.plan.layout==Layout::Split&&self.plan.sources.len()==1,"v2 exact Split input count");
        let c=&self.plan.sources[0];let expected=self.catalog.created.root_path().join(c.relative.replace('/',"\\"));
        let setting=self.plan.split_setting.context("v2 Split configuration missing")?;
        let config=if let Some(recipe)=&self.plan.crypt_split{recipe.validate_for(setting,c.size,leaf)?}else if let Some(recipe)=&self.plan.zstd_split{recipe.validate_for(setting,c.size,leaf)?}else{supported_raw_split_config(setting,c.size,leaf)?.context("v2 actual raw Split configuration refused")?};
        ensure!(source==expected&&source.canonicalize()?==source&&security::identity(source,false)?==c.source_id
            &&c.relative.rsplit('/').next()==Some(leaf)&&*mode==cloudsync_formats::large_file_streaming_chunk::LargeSplitMode::Explicit(config),"v2 Split input path/FID/config drift");Ok(())
    }
    /// The exact ARMED logical source basis, not an observation made from
    /// a potentially replaced pathname during remote member preparation.
    pub(crate) fn split_source_basis(&self)->Result<(String,u64,String)>{
        self.verify()?;ensure!(self.plan.layout==Layout::Split&&self.plan.sources.len()==1,"v2 source basis is not singleton Split");
        let c=&self.plan.sources[0];Ok((c.source_id.clone(),c.size,c.hash.clone()))
    }
    pub(crate) fn split_wire_geometry(&self)->Result<(String,u64,u32)>{
        self.verify()?;ensure!(self.plan.layout==Layout::Split&&self.plan.sources.len()==1,"v2 Split wire source count");
        let c=&self.plan.sources[0];let leaf=c.relative.rsplit('/').next().context("v2 Split leaf")?;
        let setting=self.plan.split_setting.context("v2 Split setting")?;
        if let Some(recipe)=&self.plan.crypt_split{recipe.validate_for(setting,c.size,leaf)?;return Ok((recipe.wire_name().to_owned(),recipe.wire_bytes(),recipe.primary_parts()));}
        if let Some(recipe)=&self.plan.zstd_split{recipe.validate_for(setting,c.size,leaf)?;return Ok((recipe.wire_name().to_owned(),recipe.wire_bytes(),recipe.primary_parts()));}
        let config=supported_raw_split_config(setting,c.size,leaf)?.context("v2 raw Split wire shape")?;
        Ok((leaf.to_owned(),c.size,(1+(c.size-1)/config.part_bytes).try_into()?))
    }
    pub(crate) fn verify_split_preliminary(&self,leaf:&str,extent:u64,digest:&str)->Result<()>{
        self.verify()?;ensure!(self.plan.layout==Layout::Split&&self.plan.sources.len()==1,"v2 Split preliminary source count");
        let c=&self.plan.sources[0];ensure!(c.relative.rsplit('/').next()==Some(leaf)&&c.size==extent&&c.hash==digest,"v2 Split staged source differs from durable candidate");Ok(())
    }
    pub(crate) fn verify(&self)->Result<()> {
        if self.plan.layout==Layout::Pack{require_pack_plan_policy(&self.catalog.admission.policy,self.plan.pack_reference_schema)?;}
        let(g,seal,_)=self.catalog.verify()?;self.planned.verify_current()?;self.created.verify_current()?;
        ensure!(g==self.plan.prior_generation&&seal==self.plan.prior_catalog_digest&&WitnessRef::from_issued(self.planned.reference())?==self.binding.planned&&WitnessRef::from_issued(self.created.reference())?==self.binding.created&&self.created.session_fid()==self.binding.session_fid,"v2 armed owner/session drift");
        let n:i64=self.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2 WHERE slot=1 AND operation=?1 AND phase=2 AND plan_raw=?2 AND plan_digest=?3 AND prior_generation=?4 AND prior_catalog_digest=?5 AND armed_raw=?6 AND armed_digest=?7 AND dispatch_raw IS NULL AND dispatch_digest IS NULL",params![&self.plan.operation,&self.plan_raw,&self.plan_digest,self.plan.prior_generation,&self.plan.prior_catalog_digest,&self.armed_raw,&self.armed_digest],|r|r.get(0))?;
        ensure!(n==1,"v2 ARMED record drift");Ok(())
    }
    /// E has prepared the actual local P6 intent with no provider data write.
    /// Bind its exact durable physical witness in SQL before any first PUT.
    pub(crate) fn arm_dispatch(self,witness:DispatchArmedWitness)->Result<DispatchArmedV2<'a,'w,'s>>{
        self.verify()?;witness.verify_current()?;witness.verify_before_dispatch()?;
        ensure!(witness.operation()==self.plan.operation&&witness.plan_digest()==self.plan_digest&&witness.repository_id()==self.plan.repository_id&&witness.session_fid()==self.binding.session_fid&&cloudsync_base::model::valid_path(witness.intent_relative_path())&&witness.intent_relative_path().len()<=512&&physical_id(witness.intent_fid())&&witness.intent_bytes()>0&&witness.intent_bytes()<=1024*1024&&valid_digest(witness.intent_digest()),"v2 actual P6 local intent witness mismatch");
        let r=WitnessRef::from_issued(witness.reference())?;ensure!(r.follows(&self.binding.created),"v2 dispatch physical journal sequence");
        let binding=DispatchBindingV2{witness:r,session_fid:self.binding.session_fid.clone(),intent_relative_path:witness.intent_relative_path().to_owned(),intent_fid:witness.intent_fid().to_owned(),intent_bytes:witness.intent_bytes(),intent_digest:witness.intent_digest().to_owned()};let raw=bytes(&binding)?;let digest=hash(&raw);
        let mut armed=self;
        {
            let cat=&mut *armed.catalog;let physical=&cat.physical;let created=cat.created;let admission=&cat.admission;let admission_raw=&cat.admission_raw;let admission_digest=&cat.admission_digest;
            let result=write_tx(&mut cat.db,|tx|{let(g,seal,_)=meta_v2(tx,admission_raw,admission_digest)?;ensure!(g==armed.plan.prior_generation&&seal==armed.plan.prior_catalog_digest,"v2 dispatch predecessor drift");
                ensure!(tx.execute("UPDATE main.cs_processor_pending_v2 SET phase=3,dispatch_raw=?1,dispatch_digest=?2 WHERE slot=1 AND operation=?3 AND phase=2 AND plan_raw=?4 AND plan_digest=?5 AND armed_raw=?6 AND armed_digest=?7 AND prior_generation=?8 AND prior_catalog_digest=?9 AND dispatch_raw IS NULL AND dispatch_digest IS NULL",params![&raw,&digest,&armed.plan.operation,&armed.plan_raw,&armed.plan_digest,&armed.armed_raw,&armed.armed_digest,armed.plan.prior_generation,&armed.plan.prior_catalog_digest])?==1,"v2 ARMED_SESSION→DISPATCH_ARMED CAS drift");
                witness.verify_before_dispatch()?;physical.verify(created,admission)?;Ok(())});
            if let Err(e)=result{cat.poisoned=true;return Err(e)}
        }
        let out=DispatchArmedV2{armed,binding,raw,digest,witness};out.verify_for_dispatch()?;Ok(out)
    }
}

pub(crate) struct DispatchArmedV2<'a,'w,'s>{armed:ArmedV2<'a,'w,'s>,binding:DispatchBindingV2,raw:Vec<u8>,digest:String,witness:DispatchArmedWitness}
impl<'a,'w,'s> DispatchArmedV2<'a,'w,'s>{
    fn verify_historical(&self)->Result<()> {
        let a=&self.armed;let(g,seal,_)=a.catalog.verify()?;a.planned.verify_current()?;a.created.verify_current()?;self.witness.verify_current()?;
        ensure!(g==a.plan.prior_generation&&seal==a.plan.prior_catalog_digest&&WitnessRef::from_issued(a.planned.reference())?==a.binding.planned&&WitnessRef::from_issued(a.created.reference())?==a.binding.created&&a.created.session_fid()==a.binding.session_fid&&WitnessRef::from_issued(self.witness.reference())?==self.binding.witness&&self.witness.session_fid()==self.binding.session_fid,"v2 dispatch scope drift");
        let n:i64=a.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2 WHERE slot=1 AND operation=?1 AND phase=3 AND plan_raw=?2 AND plan_digest=?3 AND prior_generation=?4 AND prior_catalog_digest=?5 AND armed_raw=?6 AND armed_digest=?7 AND dispatch_raw=?8 AND dispatch_digest=?9",params![&a.plan.operation,&a.plan_raw,&a.plan_digest,a.plan.prior_generation,&a.plan.prior_catalog_digest,&a.armed_raw,&a.armed_digest,&self.raw,&self.digest],|r|r.get(0))?;
        ensure!(n==1,"v2 DISPATCH_ARMED record drift");Ok(())
    }
    pub(crate) fn created_witness(&self)->&SessionCreatedWitness{self.armed.created}
    pub(crate) fn dispatch_witness(&self)->&DispatchArmedWitness{&self.witness}
    pub(crate) fn verify_for_dispatch(&self)->Result<()> {self.verify_historical()?;self.witness.verify_before_dispatch()?;self.verify_historical()}
    pub(crate) fn verify_intent_reference(&self,operation:&str,plan_digest:&str,repository_id:&str,session_fid:&str,relative:&str,fid:&str,extent:u64,digest:&str)->Result<()>{
        self.verify_for_dispatch()?;
        ensure!(self.armed.plan.operation==operation&&self.armed.plan_digest==plan_digest&&self.armed.plan.repository_id==repository_id
            &&self.binding.session_fid==session_fid&&self.binding.intent_relative_path==relative&&self.binding.intent_fid==fid
            &&self.binding.intent_bytes==extent&&self.binding.intent_digest==digest,"v2 SQL dispatch/retained P6 intent mismatch");Ok(())
    }
    /// Current receipt issuer must already have independently verified the
    /// actual transport/current head and exact held sources; validate the
    /// canonical typed receipt against the durable plan again before SQL ACK.
    pub(crate) fn settle(self,proof:&PublicationVerifiedWitness<'_, '_>,receipt_raw:&[u8])->Result<CommittedV2<'a,'w>>{
        self.verify_historical()?;proof.verify_current()?;
        let a=&self.armed;
        ensure!(proof.operation()==a.plan.operation&&proof.plan_digest()==a.plan_digest&&proof.repository_id()==a.plan.repository_id&&proof.session_fid()==a.binding.session_fid&&proof.receipt_digest()==hash(receipt_raw)&&!receipt_raw.is_empty()&&receipt_raw.len()<=128*1024&&physical_id(proof.baseline_fid())&&valid_digest(proof.baseline_digest()),"v2 actual publication witness mismatch");
        verify_receipt_shape(&a.plan,receipt_raw)?;
        let verified=WitnessRef::from_issued(proof.reference())?;ensure!(verified.follows(&self.binding.witness),"v2 publication physical journal sequence");
        let mut receipt_files=Vec::new();let mut paths=BTreeSet::new();let mut fids=BTreeSet::new();
        for f in proof.receipt_files(){
            ensure!(receipt_files.len()<16&&cloudsync_base::model::valid_path(f.relative_path())&&f.relative_path().len()<=512&&physical_id(f.fid())&&f.bytes()>0&&f.bytes()<=1024*1024*1024&&valid_digest(f.digest())&&paths.insert(f.relative_path().to_lowercase())&&fids.insert(f.fid().to_owned()),"v2 physical receipt census");
            receipt_files.push(PhysicalFileSeal{relative_path:f.relative_path().to_owned(),fid:f.fid().to_owned(),bytes:f.bytes(),digest:f.digest().to_owned()});
        }
        ensure!(!receipt_files.is_empty()&&receipt_files.iter().any(|f|f.fid==proof.baseline_fid()&&f.digest==proof.baseline_digest()),"v2 actual baseline receipt not in witness census");
        let publication=PublicationBindingV2{verified:verified.clone(),session_fid:self.armed.binding.session_fid.clone(),baseline_fid:proof.baseline_fid().to_owned(),baseline_digest:proof.baseline_digest().to_owned(),receipt_digest:proof.receipt_digest().to_owned(),receipt_files};
        verify_physical_receipt_files(&a.plan,&self.binding,&publication)?;
        let a=self.armed;let cat=a.catalog;let next=a.plan.prior_generation.checked_add(1).context("v2 generation")?;let p=a.plan;let pr=a.plan_raw;let pd=a.plan_digest;let binding=a.binding;let ar=a.armed_raw;let ad=a.armed_digest;let dispatch=self.binding;let dr=self.raw;let dd=self.digest;
        let physical=&cat.physical;let created=cat.created;let admission=&cat.admission;let admission_raw=&cat.admission_raw;let admission_digest=&cat.admission_digest;
        let result=write_tx(&mut cat.db,|tx|{let(g,seal,_)=meta_v2(tx,admission_raw,admission_digest)?;ensure!(g==p.prior_generation&&seal==p.prior_catalog_digest,"v2 settle predecessor CAS drift");
            ensure!(tx.query_row("SELECT count(*) FROM main.cs_processor_pending_v2 WHERE slot=1 AND operation=?1 AND phase=3 AND plan_raw=?2 AND plan_digest=?3 AND armed_raw=?4 AND armed_digest=?5 AND dispatch_raw=?6 AND dispatch_digest=?7 AND prior_generation=?8 AND prior_catalog_digest=?9",params![&p.operation,&pr,&pd,&ar,&ad,&dr,&dd,p.prior_generation,&p.prior_catalog_digest],|r|r.get::<_,i64>(0))?==1,"v2 settle ARMED drift");
            for candidate in &p.sources{let ack=AckV2{operation:p.operation.clone(),host_generation:next,candidate:candidate.clone(),plan_raw:pr.clone(),plan_digest:pd.clone(),armed:binding.clone(),dispatch:dispatch.clone(),publication:publication.clone(),receipt_raw:receipt_raw.to_vec()};let raw=bytes(&ack)?;ensure!(tx.execute("INSERT INTO main.cs_processor_ack_v2 VALUES(?1,?2,?3,?4)",params![candidate.relative.to_lowercase(),&p.operation,&raw,hash(&raw)])?==1,"v2 ACK insert");}
            let(_,new_seal)=rowset_digest(tx)?;
            ensure!(tx.execute("UPDATE main.cs_processor_meta_v2 SET generation=?1,catalog_digest=?2 WHERE slot=1 AND generation=?3 AND catalog_digest=?4 AND admission_digest=?5",params![next,&new_seal,p.prior_generation,&p.prior_catalog_digest,admission_digest])?==1,"v2 ACK meta CAS drift");
            ensure!(tx.execute("DELETE FROM main.cs_processor_pending_v2 WHERE slot=1 AND operation=?1 AND phase=3 AND plan_raw=?2 AND plan_digest=?3 AND armed_raw=?4 AND armed_digest=?5 AND dispatch_raw=?6 AND dispatch_digest=?7 AND prior_generation=?8 AND prior_catalog_digest=?9",params![&p.operation,&pr,&pd,&ar,&ad,&dr,&dd,p.prior_generation,&p.prior_catalog_digest])?==1,"v2 pending clear CAS drift");
            proof.verify_current()?;physical.verify(created,admission)?;Ok(new_seal)});
        let seal=match result{Ok(s)=>s,Err(e)=>{cat.poisoned=true;return Err(e)}};
        if let Err(e)=(||->Result<()>{cat.physical.file.sync_all()?;let(g,h,_)=cat.verify()?;ensure!(g==next&&h==seal,"v2 SQL ACK readback drift");proof.verify_current()?;Ok(())})(){cat.poisoned=true;return Err(e.context("v2 SQL ACK readback uncertain; HOLD"))}
        // The final journal event is deliberately not part of the SQL ACK row
        // (that event itself references the committed catalog digest).
        Ok(CommittedV2{catalog:cat,operation:p.operation,generation:next,catalog_digest:seal,publication:verified})
    }
}
pub(crate) struct CommittedV2<'a,'w>{catalog:&'a mut CatalogV2<'w>,operation:String,generation:u64,catalog_digest:String,publication:WitnessRef}
impl CommittedV2<'_,'_>{
    pub(crate) fn operation(&self)->&str{&self.operation}
    pub(crate) fn generation(&self)->u64{self.generation}
    pub(crate) fn catalog_digest(&self)->&str{&self.catalog_digest}
    pub(crate) fn publication_digest(&self)->&str{&self.publication.digest}
    pub(crate) fn publication_reference(&self)->(&str,u64,&str){(&self.publication.journal_id,self.publication.sequence,&self.publication.digest)}
    pub(crate) fn catalog_created_witness(&self)->&CatalogCreatedWitness{self.catalog.created}
    pub(crate) fn verify_committed(&self)->Result<()>{
        let(g,seal,_)=self.catalog.verify()?;
        ensure!(g==self.generation&&seal==self.catalog_digest&&self.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2",[],|r|r.get::<_,i64>(0))?==0,"v2 durable committed SQL drift");Ok(())
    }
    /// Complete only after the real physical issuer appends an exact final
    /// journal witness and re-reads both durable stores. Dropping this token
    /// without completing leaves the SQL result retained, but no next attempt.
    pub(crate) fn complete(self,last:HostAckWitness)->Result<()> {
        last.verify_current()?;let r=WitnessRef::from_issued(last.reference())?;
        let(g,seal,_)=self.catalog.verify()?;
        ensure!(r.follows(&self.publication)&&last.operation()==self.operation&&last.host_generation()==self.generation&&last.catalog_digest()==self.catalog_digest&&last.publication_digest()==self.publication.digest&&g==self.generation&&seal==self.catalog_digest&&self.catalog.db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2",[],|r|r.get::<_,i64>(0))?==0,"v2 final cross-store witness mismatch; HOLD");
        let prior=self.catalog.verify_completed_prefix()?;
        ensure!(self.catalog.completed.len()<16&&self.catalog.completed.len() as u64+1==g
            &&r.journal_id==prior.journal_id&&prior.sequence.checked_add(5)==Some(r.sequence),"v2 complete host witness history mismatch");
        self.catalog.completed.push(last);Ok(())
    }
}

#[path="direct_processor_catalog_v2_cold.rs"]
pub(crate) mod cold;
