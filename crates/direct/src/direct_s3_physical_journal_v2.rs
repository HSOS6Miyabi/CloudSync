// Physical v2 journal primitive, staged separately from the current v1 route.
// A reference is data, never remote or SQL authority. Issuing opaque operation
// witnesses requires a later owner that actually binds this CREATE_NEW FID into
// the remote qualification record before the first owner CAS.
use super::*;

#[path="direct_s3_physical_session_v2.rs"]
mod session_v2;
#[path="direct_s3_physical_cold_v2.rs"]
mod cold_v2;
#[doc(hidden)] pub use cold_v2::{ReadonlyS3ProcessorGrant,ReadonlySessionWitness,CurrentDirectV2Layout,DirectV2ProjectionAnchor,DirectV2AnchorRole};
#[doc(hidden)] pub use session_v2::{SessionPlannedWitness,SessionCreatedWitness,DispatchArmedWitness,PublicationVerifiedWitness,HostAckWitness};

const PHYSICAL_LEAF_V2:&str="ordinary-processor-physical-v2.intent";
const MAX_RAW_V2:usize=8*1024*1024;
const MAX_ROW_V2:usize=16*1024;
const MAX_ROWS_V2:usize=8192;

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
#[doc(hidden)] pub struct PhysicalWitnessRef{journal_id:String,seq:u64,digest:String}
impl PhysicalWitnessRef{
    pub(crate) fn journal_id(&self)->&str{&self.journal_id}
    pub(crate) fn seq(&self)->u64{self.seq}
    pub(crate) fn digest(&self)->&str{&self.digest}
}

// Phase ordering is checked on every append and cold read. A partly completed
// group is evidence to HOLD, never permission to continue it automatically.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub(super) enum PhaseV2{Qualified,CatalogCreated,SessionPlanned,SessionCreated,DispatchArmed,PublicationVerified,HostAckCommitted}
impl PhaseV2{
    fn follows(self,previous:Option<Self>)->bool{
        matches!((previous,self),(None,Self::Qualified)
            |(Some(Self::Qualified),Self::CatalogCreated)
            |(Some(Self::CatalogCreated|Self::HostAckCommitted),Self::SessionPlanned)
            |(Some(Self::SessionPlanned),Self::SessionCreated)
            |(Some(Self::SessionCreated),Self::DispatchArmed)
            |(Some(Self::DispatchArmed),Self::PublicationVerified)
            |(Some(Self::PublicationVerified),Self::HostAckCommitted))
    }
}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RowV2{
    schema:u32,journal_id:String,sequence:u64,previous:String,phase:PhaseV2,
    fact:serde_json::Value,
}
struct ParsedV2{rows:Vec<(PhaseV2,PhysicalWitnessRef)>,facts:Vec<serde_json::Value>,qualification_prefix:Option<String>}
fn parse_v2(id:&str,raw:&[u8])->Result<ParsedV2>{
    ensure!(raw.len()<=MAX_RAW_V2,"physical journal byte bound");
    ensure!(raw.is_empty()||raw.last()==Some(&b'\n'),"physical journal partial record; HOLD");
    let mut rows:Vec<(PhaseV2,PhysicalWitnessRef)>=Vec::new();let mut facts=Vec::new();
    let mut pos=0usize;let mut chain=blake3::Hasher::new();
    for line in raw.split_inclusive(|b|*b==b'\n'){
        ensure!(rows.len()<MAX_ROWS_V2&&line.len()>1&&line.len()<=MAX_ROW_V2,"physical journal record bound");
        let row:RowV2=serde_json::from_slice(&line[..line.len()-1])?;
        let sequence=(rows.len() as u64).checked_add(1).context("physical journal sequence")?;
        ensure!(row.schema==2&&row.journal_id==id&&row.sequence==sequence
            &&row.previous==chain.finalize().to_hex().as_str()
            &&row.phase.follows(rows.last().map(|r|r.0))
            &&row.fact.is_object()&&serde_json::to_vec(&row)?==line[..line.len()-1],
            "physical journal canonical chain/phase mismatch; HOLD");
        pos=pos.checked_add(line.len()).context("physical journal offset")?;
        chain.update(line);
        rows.push((row.phase,PhysicalWitnessRef{journal_id:id.to_owned(),seq:sequence,digest:chain.finalize().to_hex().to_string()}));facts.push(row.fact);
    }
    ensure!(pos==raw.len(),"physical journal extent mismatch");
    let qualification_prefix=rows.first().map(|r|r.1.digest.clone());
    Ok(ParsedV2{rows,facts,qualification_prefix})
}

// No existing journal is ever opened writable. Only the fresh issuer can
// append; cold readers preserve partial, malformed or ambiguous originals.
pub(super) struct PhysicalJournalV2{dir:DirectoryFence,file:File,id:String,raw:Vec<u8>,writable:bool,poisoned:bool}
impl PhysicalJournalV2{
    pub(super) fn create_before_qualification(dir:DirectoryFence)->Result<Self>{
        dir.verify()?;security::private_dir(&dir.path)?;exact_names(&dir.path,&[])?;
        let path=dir.path.join(PHYSICAL_LEAF_V2);
        let file=security::create_direct_s3_physical_journal_v2(&path)?;
        file.sync_all()?;
        let id=security::locked_id(&file)?;
        let out=Self{dir,file,id,raw:Vec::new(),writable:true,poisoned:false};out.verify()?;Ok(out)
    }
    fn read_cold(dir:DirectoryFence)->Result<Self>{
        dir.verify()?;security::private_dir(&dir.path)?;exact_names(&dir.path,&[PHYSICAL_LEAF_V2])?;
        let path=dir.path.join(PHYSICAL_LEAF_V2);
        let m=fs::symlink_metadata(&path)?;resident(&m)?;
        ensure!(m.is_file()&&m.len()<=MAX_RAW_V2 as u64,"physical journal extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let id=security::locked_id(&file)?;security::private_file_locked(&file)?;
        security::locked_path_matches(&file,&path)?;resident(&file.metadata()?)?;
        let mut raw=Vec::new();(&mut file).take(MAX_RAW_V2 as u64+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"physical journal bytes changed");
        let out=Self{dir,file,id,raw,writable:false,poisoned:false};out.verify()?;Ok(out)
    }
    // These two physical IDs must be bound in the prospective v2 remote
    // owner payload before any provider mutation. They are not an owner grant.
    pub(super) fn anchor_ids(&self)->Result<(&str,&str)>{self.verify()?;Ok((&self.dir.id,&self.id))}
    fn verify(&self)->Result<ParsedV2>{
        ensure!(!self.poisoned,"physical journal result uncertain; HOLD");
        self.dir.verify()?;security::private_dir(&self.dir.path)?;exact_names(&self.dir.path,&[PHYSICAL_LEAF_V2])?;
        let path=self.dir.path.join(PHYSICAL_LEAF_V2);
        let m=fs::symlink_metadata(&path)?;resident(&m)?;resident(&self.file.metadata()?)?;
        ensure!(m.is_file()&&m.len()==self.raw.len() as u64&&self.file.metadata()?.len()==m.len()
            &&security::locked_id(&self.file)?==self.id,"physical journal extent/identity mismatch");
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&path)?;
        let mut held=self.file.try_clone()?;held.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();
        held.take(MAX_RAW_V2 as u64+1).read_to_end(&mut raw)?;
        security::locked_path_matches(&self.file,&path)?;
        ensure!(raw==self.raw&&self.file.metadata()?.len()==raw.len() as u64,"physical journal bytes changed");
        parse_v2(&self.id,&raw)
    }
    fn verify_reference(&self,reference:&PhysicalWitnessRef)->Result<()>{
        let parsed=self.verify()?;
        let idx:usize=reference.seq.checked_sub(1).context("invalid physical witness sequence")?.try_into()?;
        ensure!(parsed.rows.get(idx).is_some_and(|r|&r.1==reference),"physical witness not in held history");
        Ok(())
    }
    fn qualification_prefix_digest(&self)->Result<String>{
        self.verify()?.qualification_prefix.context("physical journal not qualified; HOLD")
    }
    // Primitive deliberately private: callers cannot create operation
    // witnesses from arbitrary facts. The later actual owner issuer must
    // prove typed phase evidence before calling this method.
    fn encode_next(&self,phase:PhaseV2,fact:serde_json::Value)->Result<Vec<u8>>{
        ensure!(self.writable&&!self.poisoned,"physical journal not fresh writable");
        let parsed=self.verify()?;
        ensure!(parsed.rows.len()<MAX_ROWS_V2&&phase.follows(parsed.rows.last().map(|r|r.0))&&fact.is_object(),
            "physical journal phase refused");
        let sequence=(parsed.rows.len() as u64).checked_add(1).context("physical journal sequence")?;
        let row=RowV2{schema:2,journal_id:self.id.clone(),sequence,previous:digest(&self.raw),phase,fact};
        let mut line=serde_json::to_vec(&row)?;line.push(b'\n');
        ensure!(line.len()<=MAX_ROW_V2&&self.raw.len().checked_add(line.len()).is_some_and(|n|n<=MAX_RAW_V2),
            "physical journal write bound");
        Ok(line)
    }
    // Poison before the first fallible write/seek: an error may leave a partial
    // durable record even when the in-memory history is unchanged. Only exact
    // post-sync readback can yield a witness; do not truncate/retry on ambiguity.
    pub(super) fn append_fact(&mut self,phase:PhaseV2,fact:serde_json::Value)->Result<PhysicalWitnessRef>{
        let line=self.encode_next(phase,fact)?;
        self.poisoned=true;
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&line)?;self.file.sync_all()?;
        self.raw.extend_from_slice(&line);
        self.poisoned=false;
        match self.verify(){
            Ok(p)=>p.rows.last().map(|r|r.1.clone()).context("physical journal readback absent"),
            Err(e)=>{self.poisoned=true;Err(e.context("physical journal readback uncertain; HOLD"))}
        }
    }
}

// The first real v2 grant is not an alias of the public v1 grant. The inner
// store/session mutation API is not exposed. Later dispatch integration must
// accept only an actual typed F2 pending + held P6 intent witness.
use cloudsync_base::{allow_roots::Selection,processor_policy::Policy};
use cloudsync_formats::{large_file_chunk_policy::LargeFileSplitPolicyV2,repository_key_codec::PublicParameters};

#[doc(hidden)] pub struct ActiveS3GrantV2{grant:Arc<ActiveS3Grant>,journal:std::sync::Mutex<PhysicalJournalV2>}
impl ActiveS3GrantV2{
    pub(crate) fn binding(&self)->&Binding{self.grant.binding()}
    pub(crate) fn root_path(&self)->Result<&Path>{self.verify()?;self.grant.root_path()}
    pub(crate) fn repository_id(&self,kind:&str,logical:&str)->Result<String>{self.verify()?;self.grant.repository_id(kind,logical)}
    pub(crate) fn verify(&self)->Result<()>{
        self.grant.verify()?;
        let journal=self.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        let parsed=journal.verify()?;
        let fact=parsed.facts.first().context("v2 qualification missing")?;
        let(dir,fid)=journal.anchor_ids()?;
        let owner:serde_json::Value=serde_json::from_slice(&self.grant.owner_bytes)?;
        ensure!(self.grant.catalog.db_v2&&owner.get("schema").and_then(serde_json::Value::as_u64)==Some(2)
            &&owner.get("physical_dir").and_then(serde_json::Value::as_str)==Some(dir)
            &&owner.get("physical_journal").and_then(serde_json::Value::as_str)==Some(fid)
            &&fact.get("owner_digest").and_then(serde_json::Value::as_str)==Some(digest(&self.grant.owner_bytes).as_str())
            &&fact.get("qualification_journal_digest").and_then(serde_json::Value::as_str)==Some(digest(&self.grant.journal.raw).as_str()),
            "v2 physical owner anchor changed");
        Ok(())
    }
    pub(crate) fn create_catalog_v2(self:&Arc<Self>,policy:Policy,split:LargeFileSplitPolicyV2,selection:Selection,key_parameters:PublicParameters)->Result<(CatalogCreatedWitness,File)>{
        // Reject unsupported checksum selection before owner re-observation,
        // durable CatalogCreated, creating a DB or any payload dispatch.
        crate::direct::direct_processor_dispatch::require_fixed_native_v2_checksum_off(&split)?;
        // Validate the exact canonical prospective row before any DB creation
        // or new remote owner read. The already completed qualification and
        // its held files remain retained if admission is too large.
        self.grant.local_verify()?;
        let policy=policy.checked()?;
        let selection=selection.checked().map_err(|e|anyhow::anyhow!("v2 selection: {e:?}"))?;
        ensure!(policy.binding()==self.grant.binding()&&split.binding()==self.grant.binding()
            &&policy.revision()==1&&split.revision()==1&&key_parameters.scheme==1&&key_parameters.key_version==1&&key_parameters.salt!=[0;32],
            "v2 initial policy scope mismatch");
        let preadmission=serde_json::to_value((&policy,&split,&selection,&key_parameters))?;
        let catalog=&self.grant.catalog;
        let fact_for=|prefix:&str,db_fid:&str|serde_json::json!({"binding":self.grant.binding(),"owner":self.grant.owner_incarnation(),"epoch":self.grant.remote_epoch(),
            "root_fid":self.grant.owner.root.id,"catalog_root_fid":catalog.dir.id,"catalog_marker_fid":catalog.id,"db_fid":db_fid,
            "qualification_prefix_digest":prefix,"preadmission":preadmission});
        // locked_id always emits 8 lowercase hex + ':' + 16 lowercase hex.
        // This stand-in is used ONLY for byte counting, never a durable fact.
        const COUNT_ONLY_FID:&str="00000000:0000000000000000";
        let qualification_prefix={
            let journal=self.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
            let parsed=journal.verify()?;
            ensure!(parsed.rows.len()==1&&parsed.rows[0].0==PhaseV2::Qualified,"v2 catalog already attempted; HOLD");
            exact_names(&catalog.dir.path,&[INTENT])?;
            let prefix=journal.qualification_prefix_digest()?;
            let _=journal.encode_next(PhaseV2::CatalogCreated,fact_for(&prefix,COUNT_ONLY_FID))?;
            prefix
        };
        self.verify()?;
        let mut journal=self.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        let parsed=journal.verify()?;
        ensure!(parsed.rows.len()==1&&parsed.rows[0].0==PhaseV2::Qualified
            &&journal.qualification_prefix_digest()?==qualification_prefix,"v2 catalog qualification changed; HOLD");
        exact_names(&catalog.dir.path,&[INTENT])?;
        let counted=journal.encode_next(PhaseV2::CatalogCreated,fact_for(&qualification_prefix,COUNT_ONLY_FID))?.len();
        let db_path=catalog.dir.path.join("ordinary-processor-catalog-v2.sqlite");
        let db=security::create_direct_processor_catalog_v2_child(&db_path)?;
        db.sync_all()?;let db_fid=security::locked_id(&db)?;
        security::private_file_locked(&db)?;security::locked_path_matches(&db,&db_path)?;
        ensure!(db.metadata()?.len()==0&&db_fid.len()==COUNT_ONLY_FID.len()
            &&db_fid.as_bytes()[8]==b':'&&db_fid.bytes().enumerate().all(|(i,b)|i==8||b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
            "v2 new database extent/identity format");
        let fact=fact_for(&qualification_prefix,&db_fid);
        ensure!(journal.encode_next(PhaseV2::CatalogCreated,fact.clone())?.len()==counted,"v2 catalog exact row count changed");
        let reference=journal.append_fact(PhaseV2::CatalogCreated,fact.clone())?;
        drop(journal);
        let witness=CatalogCreatedWitness{owner:self.clone(),db:db.try_clone()?,db_path,db_fid,reference,qualification_prefix,fact};
        witness.verify_current()?;Ok((witness,db))
    }
}

#[doc(hidden)] pub fn qualify_owned_loopback_v2(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,explicit:bool)->Result<Arc<ActiveS3GrantV2>>{
    let(grant,physical)=qualify_owned_loopback_draft_scoped(root,state,storage,journal_state,catalog_state,Some(physical_state),reviewed,explicit)?;
    let out=Arc::new(ActiveS3GrantV2{grant,journal:std::sync::Mutex::new(physical.context("v2 physical owner anchor absent")?)});
    out.verify()?;Ok(out)
}

// Opaque issued token, no Serialize/Deserialize and no public constructor.
// Holds actual db FID no-delete and current owner, not just a path or digest.
#[doc(hidden)] pub struct CatalogCreatedWitness{
    owner:Arc<ActiveS3GrantV2>,db:File,db_path:PathBuf,db_fid:String,reference:PhysicalWitnessRef,
    qualification_prefix:String,fact:serde_json::Value,
}
impl CatalogCreatedWitness{
    pub(crate) fn reference(&self)->&PhysicalWitnessRef{&self.reference}
    pub(crate) fn db_path(&self)->&Path{&self.db_path}
    pub(crate) fn db_fid(&self)->&str{&self.db_fid}
    pub(crate) fn binding(&self)->&Binding{self.owner.grant.binding()}
    pub(crate) fn owner_incarnation(&self)->&str{self.owner.grant.owner_incarnation()}
    pub(crate) fn remote_epoch(&self)->&str{self.owner.grant.remote_epoch()}
    pub(crate) fn root_fid(&self)->&str{&self.owner.grant.owner.root.id}
    pub(crate) fn root_path(&self)->&Path{&self.owner.grant.owner.root.path}
    pub(crate) fn catalog_root_fid(&self)->&str{&self.owner.grant.catalog.dir.id}
    pub(crate) fn catalog_marker_fid(&self)->&str{&self.owner.grant.catalog.id}
    pub(crate) fn qualification_prefix_digest(&self)->&str{&self.qualification_prefix}
    pub(crate) fn verify_current(&self)->Result<()>{
        self.owner.verify()?;let j=self.owner.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        j.verify_reference(&self.reference)?;
        let parsed=j.verify()?;ensure!(parsed.facts.get(1)==Some(&self.fact)&&j.qualification_prefix_digest()?==self.qualification_prefix,
            "v2 catalog physical historical fact mismatch");
        resident(&self.db.metadata()?)?;security::private_file_locked(&self.db)?;
        security::locked_path_matches(&self.db,&self.db_path)?;
        ensure!(security::locked_id(&self.db)?==self.db_fid&&security::identity(&self.db_path,false)?==self.db_fid,
            "v2 held database identity changed");
        Ok(())
    }
    pub(crate) fn verify_admission(&self,policy:&Policy,split:&LargeFileSplitPolicyV2,selection:&Selection,key_parameters:&PublicParameters)->Result<()>{
        self.verify_current()?;
        ensure!(self.fact.get("preadmission")==Some(&serde_json::to_value((policy,split,selection,key_parameters))?),
            "v2 policy/selection/key parameters differ from physical preadmission");
        Ok(())
    }
}
