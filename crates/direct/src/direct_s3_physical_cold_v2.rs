// Read-only V2 owner anchor component, deliberately not a data-bearing grant.
// The later local SQL/session/receipt chain and current P6 remote proof must
// qualify before any externally visible cold-read success. No mutation API.
use crate::remote_store::OpenDirectStore;
use super::*;

struct HeldV2CatalogMarker{dir:DirectoryFence,file:std::sync::Mutex<File>,id:String,raw:Vec<u8>,owner:String,epoch:String}
impl HeldV2CatalogMarker{
    fn open(dir:DirectoryFence,scope:&str,physical_dir:&str,physical_journal:&str)->Result<Self>{
        dir.verify()?;security::private_dir(&dir.path)?;
        let path=dir.path.join(INTENT);let m=fs::symlink_metadata(&path)?;resident(&m)?;
        ensure!(m.is_file()&&m.len()>0&&m.len()<=MAX_RECORD as u64,"v2 cold catalog marker extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let id=security::locked_id(&file)?;resident(&file.metadata()?)?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        let mut raw=Vec::new();(&mut file).take(MAX_RECORD as u64+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"v2 cold marker extent changed");
        let v:serde_json::Value=serde_json::from_slice(&raw)?;
        let owner=text_fact(&v,"owner")?;let epoch=text_fact(&v,"epoch")?;
        ensure!(model::valid_hash(&owner)&&model::valid_hash(&epoch)&&raw==serde_json::to_vec(
            &serde_json::json!({"schema":2,"phase":"processor_catalog_owner_v2","scope":scope,"owner":owner,"epoch":epoch,
                "physical_dir":physical_dir,"physical_journal":physical_journal}))?,"v2 cold marker/anchor mismatch");
        let out=Self{dir,file:std::sync::Mutex::new(file),id,raw,owner,epoch};out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.dir.verify()?;security::private_dir(&self.dir.path)?;
        let path=self.dir.path.join(INTENT);let m=fs::symlink_metadata(&path)?;resident(&m)?;
        let mut f=self.file.lock().map_err(|_|anyhow::anyhow!("v2 cold catalog marker lock poisoned"))?;
        resident(&f.metadata()?)?;security::private_file_locked(&f)?;security::locked_path_matches(&f,&path)?;
        ensure!(m.is_file()&&m.len()==self.raw.len() as u64&&f.metadata()?.len()==m.len()&&security::locked_id(&f)?==self.id,
            "v2 cold catalog marker physical drift");
        f.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&mut *f).take(MAX_RECORD as u64+1).read_to_end(&mut raw)?;
        security::locked_path_matches(&f,&path)?;ensure!(raw==self.raw,"v2 cold catalog marker bytes changed");Ok(())
    }
}

struct ColdV2OwnerAnchor{
    owner:LocalDraftRequalification,config:HeldFixtureConfig,qualification_journal:AttemptJournal,
    physical:PhysicalJournalV2,marker:HeldV2CatalogMarker,binding:Binding,
    qualification:CompletedPrepublication,owner_bytes:Vec<u8>,bucket:String,prefix:String,
}
impl ColdV2OwnerAnchor{
    // No writable ordinary Workspace/Index/store operation; the existing
    // draft is read/no-delete locked. Ordinary/draft active writer excluded.
    // This alone never qualifies actual catalog or session state.
    fn open(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,explicit:bool)->Result<Self>{
        let owner=requalify_existing_local_draft(root,state,storage,reviewed,explicit)?;
        let config=HeldFixtureConfig::open(&owner)?;
        let(bucket,prefix)=literal_fixture_config(&config.config)?;
        let journal_dir=DirectoryFence::open(journal_state)?;let catalog_dir=DirectoryFence::open(catalog_state)?;let physical_dir=DirectoryFence::open(physical_state)?;
        for dir in [&journal_dir,&catalog_dir,&physical_dir]{
            ensure!(separated(&dir.path,&owner.root.path)&&separated(&dir.path,&owner.state.path)&&separated(&dir.path,&config.path),
                "v2 cold state overlaps selected owner");
        }
        ensure!(separated(&journal_dir.path,&catalog_dir.path)&&separated(&journal_dir.path,&physical_dir.path)
            &&separated(&catalog_dir.path,&physical_dir.path),"v2 cold independent state overlap");
        let physical=PhysicalJournalV2::read_cold(physical_dir)?;
        let parsed=physical.verify()?;
        ensure!(parsed.rows.len()>=2&&parsed.rows.len()<=82
            &&parsed.rows.last().is_some_and(|r|matches!(r.0,PhaseV2::CatalogCreated|PhaseV2::HostAckCommitted)),
            "v2 physical journal incomplete; HOLD");
        let(physical_dir_id,physical_id)=physical.anchor_ids()?;
        let marker=HeldV2CatalogMarker::open(catalog_dir,&owner.scope_digest,physical_dir_id,physical_id)?;
        let qualification_journal=AttemptJournal::inspect_sealed(journal_dir)?;
        let binding=Binding::new("direct-s3",&owner.draft.destination_digest,&owner.scope_digest)
            .map_err(|_|anyhow::anyhow!("v2 cold dedicated binding"))?;
        let v1_scope=qualification_scope_fields(&owner,&config,&qualification_journal,&marker.dir.id,&marker.id)?;
        let journal_scope=digest(&serde_json::to_vec(&("direct-s3-physical-v2",&v1_scope,physical_dir_id,physical_id))?);
        let owner_bytes=serde_json::to_vec(&serde_json::json!({"schema":2,"draft":owner.scope_digest,"destination":owner.draft.destination_digest,
            "local_database":owner.database_digest,"qualification_scope":journal_scope,"binding":binding,"owner":marker.owner,
            "epoch":marker.epoch,"physical_dir":physical_dir_id,"physical_journal":physical_id}))?;
        ensure!(owner_bytes.len()<=4096,"v2 cold owner bytes bound");
        let qualification=qualify_completed_journal_at_scope(&qualification_journal,&owner,&journal_scope,&owner_bytes,&marker.owner)?;
        let want=serde_json::json!({"owner":marker.owner,"epoch":marker.epoch,"binding":binding,"owner_etag":qualification.owner_etag,
            "owner_digest":digest(&owner_bytes),"qualification_journal_id":qualification_journal.id,
            "qualification_journal_digest":digest(&qualification_journal.raw),"physical_dir":physical_dir_id,
            "physical_journal":physical_id,"probe":qualification.probe_key,"probe_etag":qualification.probe_etag});
        ensure!(parsed.facts.first()==Some(&want),"v2 cold physical Qualified fact mismatch");
        // Check catalog-created physical admission fields before opening any
        // remote operator. The independent SQL inspector later reconstructs
        // exact canonical admission, and confirms actual DB/receipt FIDs.
        let created=parsed.facts.get(1).context("v2 cold catalog creation fact absent")?;
        ensure!(created.get("binding")==Some(&serde_json::to_value(&binding)?)
            &&created.get("owner").and_then(serde_json::Value::as_str)==Some(marker.owner.as_str())
            &&created.get("epoch").and_then(serde_json::Value::as_str)==Some(marker.epoch.as_str())
            &&created.get("root_fid").and_then(serde_json::Value::as_str)==Some(owner.root.id.as_str())
            &&created.get("catalog_root_fid").and_then(serde_json::Value::as_str)==Some(marker.dir.id.as_str())
            &&created.get("catalog_marker_fid").and_then(serde_json::Value::as_str)==Some(marker.id.as_str())
            &&created.get("qualification_prefix_digest").and_then(serde_json::Value::as_str)==parsed.qualification_prefix.as_deref(),
            "v2 cold catalog creation owner/physical anchor mismatch");
        let out=Self{owner,config,qualification_journal,physical,marker,binding,qualification,owner_bytes,bucket,prefix};
        out.verify_local_anchor()?;Ok(out)
    }
    fn verify_local_anchor(&self)->Result<()>{
        self.owner.verify()?;self.config.verify()?;self.qualification_journal.verify()?;self.physical.verify()?;self.marker.verify()
    }
    // This private method is called only after the full local catalog/session
    // and receipt chain is validated. No Store even constructed in open().
    fn verify_current_anchor(&self)->Result<Store>{
        self.verify_local_anchor()?;
        let store=self.config.config.open_direct()?;
        let(op,rt)=parts(&store)?;
        ensure!(op.info().scheme()=="s3"&&op.info().root()==self.prefix&&op.info().name()==self.bucket,"v2 cold operator changed");
        let owner=s3_active_qualification_get_full_once(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,OWNER_KEY,&self.qualification.owner_etag,4096,
            Some(self.owner_bytes.len() as u64),Some(&digest(&self.owner_bytes)))
            .map_err(|_|anyhow::anyhow!("v2 cold current owner not verified"))?;
        ensure!(owner==self.owner_bytes,"v2 cold current owner bytes changed");
        let probe=s3_active_qualification_get_full_once(op,store.remote_http_security().context("S3 connection policy unavailable")?,rt,&self.qualification.probe_key,&self.qualification.probe_etag,1024,
            Some(BODY2.len() as u64),Some(&digest(BODY2)))
            .map_err(|_|anyhow::anyhow!("v2 cold retained probe not verified"))?;
        ensure!(probe==BODY2,"v2 cold retained probe bytes changed");
        self.verify_local_anchor()?;Ok(store)
    }
}
// Independent bounded physical DB/session/receipt chain. The SQL component
// receives only facts reconstructed from the actually held journal; it never
// supplies its own expected facts. No Store until all local checks complete.
use crate::direct::direct_processor_catalog::catalog_v2::cold::{
    ExpectedColdV2,ColdJournalOperation,ColdReceiptFile,LocalV2ColdChain,canonical_admission_from_physical,inspect_idle_v2_chain};
const V2_DB_LEAF:&str="ordinary-processor-catalog-v2.sqlite";
const V2_DB_MAX:u64=512*1024*1024;
const V2_RECEIPT_MAX:u64=1024*1024;
const V2_COLD_OUTPUT_MAX:u64=1024*1024*1024;

fn valid_fid_v2(s:&str)->bool{
    let b=s.as_bytes();b.len()==25&&b[8]==b':'&&b.iter().enumerate().all(|(i,b)|i==8||b.is_ascii_digit()||(b'a'..=b'f').contains(b))
}
fn digest_held_v2(f:&mut File,extent:u64)->Result<String>{
    f.seek(SeekFrom::Start(0))?;
    let mut h=blake3::Hasher::new();let mut remain=extent;let mut buf=vec![0u8;64*1024];
    while remain>0{
        let n:usize=remain.min(buf.len() as u64).try_into()?;
        f.read_exact(&mut buf[..n])?;h.update(&buf[..n]);remain-=n as u64;
    }
    let mut extra=[0u8;1];ensure!(f.read(&mut extra)?==0,"v2 cold file trailing bytes");
    Ok(h.finalize().to_hex().to_string())
}
struct ColdHeldFileV2{path:PathBuf,file:std::sync::Mutex<File>,fid:String,bytes:u64,digest:String}
impl ColdHeldFileV2{
    fn open(path:PathBuf,fid:&str,bytes:Option<u64>,expected_digest:Option<&str>,max:u64)->Result<Self>{
        ensure!(valid_fid_v2(fid)&&expected_digest.is_none_or(model::valid_hash),"v2 cold file expected identity/digest");
        let m=fs::symlink_metadata(&path)?;resident(&m)?;
        ensure!(m.is_file()&&m.len()>0&&m.len()<=max&&bytes.is_none_or(|n|n==m.len()),"v2 cold file named extent");
        let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        resident(&file.metadata()?)?;security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        ensure!(file.metadata()?.len()==m.len()&&security::locked_id(&file)?==fid,"v2 cold held file identity/extent");
        let digest=digest_held_v2(&mut file,m.len())?;
        ensure!(expected_digest.is_none_or(|d|d==digest),"v2 cold held file digest mismatch");
        let out=Self{path,file:std::sync::Mutex::new(file),fid:fid.to_owned(),bytes:m.len(),digest};out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        let m=fs::symlink_metadata(&self.path)?;resident(&m)?;
        let mut f=self.file.lock().map_err(|_|anyhow::anyhow!("v2 cold file lock poisoned"))?;
        resident(&f.metadata()?)?;security::private_file_locked(&f)?;security::locked_path_matches(&f,&self.path)?;
        ensure!(m.is_file()&&m.len()==self.bytes&&f.metadata()?.len()==self.bytes&&security::locked_id(&f)?==self.fid
            &&security::identity(&self.path,false)?==self.fid,"v2 cold held file physical drift");
        ensure!(digest_held_v2(&mut f,self.bytes)?==self.digest,"v2 cold held file bytes changed");
        security::locked_path_matches(&f,&self.path)?;ensure!(f.metadata()?.len()==self.bytes,"v2 cold held extent changed");Ok(())
    }
    fn verify_db_header(&self)->Result<()>{
        let mut f=self.file.lock().map_err(|_|anyhow::anyhow!("v2 cold DB lock poisoned"))?;
        ensure!(self.bytes>=100,"v2 cold DB too short");
        f.seek(SeekFrom::Start(0))?;let mut h=[0u8;100];f.read_exact(&mut h)?;
        ensure!(&h[..16]==b"SQLite format 3\0"&&h[18]==1&&h[19]==1
            &&u32::from_be_bytes(h[60..64].try_into()?)==2&&u32::from_be_bytes(h[68..72].try_into()?)==0x43535032,
            "v2 cold SQLite header/version not rollback-format");
        Ok(())
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ColdScopeV2{operation:String,plan_digest:String,repository_id:String,kind:String,logical:String,session_name:String}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct ColdSealV2{relative_path:String,fid:String,bytes:u64,digest:String}
fn fact_text(v:&serde_json::Value,k:&str)->Result<String>{text_fact(v,k)}
fn fact_u64(v:&serde_json::Value,k:&str)->Result<u64>{v.get(k).and_then(serde_json::Value::as_u64).context("v2 cold numeric fact")}
fn cold_roles(kind:&str)->Result<(&'static str,&'static [&'static str])>{
    match kind{
        "pack"=>Ok(("s3-data-pack-journal",&["active-pack-body-receipt.json","active-manifest-receipt.json",
            "active-head-dispatched.marker","active-head-receipt.json","latest-baseline.json"])),
        "split"=>Ok(("s3-data-split-journal",&["active-split-intent.json","active-split-parts-receipt.json",
            "active-split-head-receipt.json","latest-split-baseline.json"])),
        _=>anyhow::bail!("v2 cold unexpected layout")
    }
}
struct ColdOperationV2{
    scope:ColdScopeV2,session:DirectoryFence,journal:DirectoryFence,initial_seal:ColdSealV2,initial:ColdHeldFileV2,
    seals:Vec<ColdSealV2>,files:Vec<ColdHeldFileV2>,baseline_fid:String,baseline_digest:String,receipt_digest:String,
    planned:PhysicalWitnessRef,created:PhysicalWitnessRef,dispatch:PhysicalWitnessRef,publication:PhysicalWitnessRef,host_ack:PhysicalWitnessRef,
    host_generation:u64,host_catalog_digest:String,
}
impl ColdOperationV2{
    fn open(anchor:&ColdV2OwnerAnchor,parsed:&ParsedV2,idx:usize,generation:u64)->Result<Self>{
        let refs=parsed.rows.get(idx..idx+5).context("v2 cold operation physical refs incomplete")?;
        let facts=parsed.facts.get(idx..idx+5).context("v2 cold operation facts incomplete")?;
        let scope:ColdScopeV2=serde_json::from_value(facts[0].clone())?;
        ensure!(serde_json::to_value(&scope)?==facts[0]&&model::valid_hash(&scope.operation)&&model::valid_hash(&scope.plan_digest)
            &&model::valid_hash(&scope.repository_id)&&scope.logical.len()<=512
            &&(model::valid_path(&scope.logical)||scope.logical.is_empty()&&scope.kind=="pack")
            &&scope.repository_id==digest(&serde_json::to_vec(&(anchor.marker.owner.as_str(),anchor.marker.epoch.as_str(),scope.kind.as_str(),scope.logical.as_str()))?)
            &&scope.session_name==format!("session-{}-{}",scope.kind,scope.repository_id),"v2 cold planned scope mismatch");
        let(role,roles)=cold_roles(&scope.kind)?;
        let planned=refs[0].1.clone();let created=refs[1].1.clone();let dispatch=refs[2].1.clone();let publication=refs[3].1.clone();let host_ack=refs[4].1.clone();
        ensure!(refs[0].0==PhaseV2::SessionPlanned&&refs[1].0==PhaseV2::SessionCreated&&refs[2].0==PhaseV2::DispatchArmed
            &&refs[3].0==PhaseV2::PublicationVerified&&refs[4].0==PhaseV2::HostAckCommitted&&host_ack.seq()==2+generation*5,
            "v2 cold actual journal phase sequence");
        let session_fid=fact_text(&facts[1],"session_fid")?;
        ensure!(valid_fid_v2(&session_fid)&&facts[1]==serde_json::json!({"scope":scope,"planned":planned,"session_fid":session_fid}),
            "v2 cold actual created fact mismatch");
        let session=DirectoryFence::open(&anchor.marker.dir.path.join(&scope.session_name))?;
        ensure!(session.id==session_fid&&session.path==anchor.marker.dir.path.join(&scope.session_name),"v2 cold actual session FID changed");
        security::private_dir(&session.path)?;
        if scope.kind=="split"{exact_names(&session.path,&[role,"ordinary-processor-cold.bin"])?;}else{exact_names(&session.path,&[role])?;}
        let journal=DirectoryFence::open(&session.path.join(role))?;
        ensure!(journal.path==session.path.join(role),"v2 cold P6 journal physical path");
        security::private_dir(&journal.path)?;
        let initial_seal=ColdSealV2{relative_path:fact_text(&facts[2],"intent_relative_path")?,fid:fact_text(&facts[2],"intent_fid")?,
            bytes:fact_u64(&facts[2],"intent_bytes")?,digest:fact_text(&facts[2],"intent_digest")?};
        ensure!(initial_seal.relative_path==format!("{role}/v2-dispatch-intent.json")&&facts[2]==serde_json::json!(
            {"scope":scope,"created":created,"session_fid":session_fid,"intent_relative_path":initial_seal.relative_path,
                "intent_fid":initial_seal.fid,"intent_bytes":initial_seal.bytes,"intent_digest":initial_seal.digest}),
            "v2 cold original dispatch fact mismatch");
        let initial=ColdHeldFileV2::open(journal.path.join("v2-dispatch-intent.json"),&initial_seal.fid,Some(initial_seal.bytes),Some(&initial_seal.digest),V2_RECEIPT_MAX)?;
        let baseline_fid=fact_text(&facts[3],"baseline_fid")?;let baseline_digest=fact_text(&facts[3],"baseline_digest")?;
        let receipt_digest=fact_text(&facts[3],"receipt_digest")?;
        let seals:Vec<ColdSealV2>=serde_json::from_value(facts[3].get("receipt_files").context("v2 cold publication receipt files")?.clone())?;
        let expected_count=roles.len()+if scope.kind=="split"{1}else{0};
        ensure!(model::valid_hash(&receipt_digest)&&seals.len()==expected_count&&facts[3]==serde_json::json!({"scope":scope,
            "dispatch":dispatch,"session_fid":session_fid,"baseline_fid":baseline_fid,"baseline_digest":baseline_digest,
            "receipt_digest":receipt_digest,"receipt_files":seals}),"v2 cold actual publication fact mismatch");
        let base=seals.get(roles.len()-1).context("v2 cold baseline absent")?;
        ensure!(base.fid==baseline_fid&&base.digest==baseline_digest,"v2 cold baseline role mismatch");
        let mut names=vec!["v2-dispatch-intent.json"];names.extend_from_slice(roles);exact_names(&journal.path,&names)?;
        let mut files=Vec::new();let mut fids=std::collections::BTreeSet::from([initial_seal.fid.clone()]);
        for (i,seal) in seals.iter().enumerate(){
            let (path,max)=if let Some(leaf)=roles.get(i){
                ensure!(seal.relative_path==format!("{role}/{leaf}"),"v2 cold journal receipt role mismatch");
                (journal.path.join(leaf),V2_RECEIPT_MAX)
            }else{
                ensure!(scope.kind=="split"&&seal.relative_path=="ordinary-processor-cold.bin","v2 cold output receipt role mismatch");
                (session.path.join(&seal.relative_path),V2_COLD_OUTPUT_MAX)
            };
            ensure!(fids.insert(seal.fid.clone()),"v2 cold physical receipt alias");
            files.push(ColdHeldFileV2::open(path,&seal.fid,Some(seal.bytes),Some(&seal.digest),max)?);
        }
        let host_generation=fact_u64(&facts[4],"host_generation")?;let host_catalog_digest=fact_text(&facts[4],"catalog_digest")?;
        ensure!(host_generation==generation&&model::valid_hash(&host_catalog_digest)&&facts[4]==serde_json::json!({"scope":scope,
            "publication":publication,"session_fid":session_fid,"host_generation":host_generation,"catalog_digest":host_catalog_digest}),
            "v2 cold final host ACK fact mismatch");
        let out=Self{scope,session,journal,initial_seal,initial,seals,files,baseline_fid,baseline_digest,receipt_digest,
            planned,created,dispatch,publication,host_ack,host_generation,host_catalog_digest};
        out.verify()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.session.verify()?;self.journal.verify()?;security::private_dir(&self.session.path)?;security::private_dir(&self.journal.path)?;
        let(role,roles)=cold_roles(&self.scope.kind)?;
        if self.scope.kind=="split"{exact_names(&self.session.path,&[role,"ordinary-processor-cold.bin"])?;}else{exact_names(&self.session.path,&[role])?;}
        let mut names=vec!["v2-dispatch-intent.json"];names.extend_from_slice(roles);exact_names(&self.journal.path,&names)?;
        ensure!(self.journal.path==self.session.path.join(role)&&self.files.len()==self.seals.len(),"v2 cold session membership changed");
        self.initial.verify()?;for file in &self.files{file.verify()?;}Ok(())
    }
    fn receipt_views(&self)->Vec<ColdReceiptFile<'_>>{
        self.seals.iter().map(|s|ColdReceiptFile{relative_path:&s.relative_path,fid:&s.fid,bytes:s.bytes,digest:&s.digest}).collect()
    }
    fn operation_view<'a>(&'a self,receipt_files:&'a [ColdReceiptFile<'a>])->ColdJournalOperation<'a>{
        ColdJournalOperation{operation:&self.scope.operation,plan_digest:&self.scope.plan_digest,repository_id:&self.scope.repository_id,
            session_name:&self.scope.session_name,session_fid:&self.session.id,intent_relative_path:&self.initial_seal.relative_path,
            intent_fid:&self.initial_seal.fid,intent_bytes:self.initial_seal.bytes,intent_digest:&self.initial_seal.digest,
            baseline_fid:&self.baseline_fid,baseline_digest:&self.baseline_digest,receipt_digest:&self.receipt_digest,receipt_files,
            planned:&self.planned,created:&self.created,dispatch:&self.dispatch,publication:&self.publication,host_ack:&self.host_ack,
            host_generation:self.host_generation,host_catalog_digest:&self.host_catalog_digest,host_publication_digest:self.publication.digest()}
    }
}

#[doc(hidden)] pub struct ReadonlyS3ProcessorGrant{
    anchor:ColdV2OwnerAnchor,db:ColdHeldFileV2,operations:Vec<ColdOperationV2>,chain:LocalV2ColdChain,
}
impl ReadonlyS3ProcessorGrant{
    #[doc(hidden)] pub fn open(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,explicit:bool)->Result<Self>{
        let anchor=ColdV2OwnerAnchor::open(root,state,storage,journal_state,catalog_state,physical_state,reviewed,explicit)?;
        let parsed=anchor.physical.verify()?;
        ensure!((parsed.rows.len()-2)%5==0,"v2 cold partial operation; HOLD");
        let generation=(parsed.rows.len()-2)/5;ensure!(generation<=16,"v2 cold generation bound");
        let created=parsed.facts.get(1).context("v2 cold catalog created absent")?;
        let db_fid=fact_text(created,"db_fid")?;let preadmission=created.get("preadmission").context("v2 cold preadmission absent")?;
        let prefix=parsed.qualification_prefix.as_deref().context("v2 cold qualification prefix")?;
        ensure!(created==&serde_json::json!({"binding":anchor.binding,"owner":anchor.marker.owner,"epoch":anchor.marker.epoch,
            "root_fid":anchor.owner.root.id,"catalog_root_fid":anchor.marker.dir.id,"catalog_marker_fid":anchor.marker.id,"db_fid":db_fid,
            "qualification_prefix_digest":prefix,"preadmission":preadmission}),"v2 cold exact catalog-created fact mismatch");
        let catalog_created=&parsed.rows[1].1;
        let admission_raw=canonical_admission_from_physical(catalog_created,&anchor.binding,&anchor.marker.owner,&anchor.marker.epoch,
            &anchor.owner.root.id,&anchor.marker.dir.id,&anchor.marker.id,&db_fid,prefix,preadmission)?;
        let db=ColdHeldFileV2::open(anchor.marker.dir.path.join(V2_DB_LEAF),&db_fid,None,None,V2_DB_MAX)?;
        db.verify_db_header()?;
        let mut operations=Vec::new();let mut names=std::collections::BTreeSet::from([INTENT.to_owned(),V2_DB_LEAF.to_owned()]);
        let mut ops=std::collections::BTreeSet::new();let mut repos=std::collections::BTreeSet::new();let mut fids=std::collections::BTreeSet::new();
        let(physical_dir,physical_id)=anchor.physical.anchor_ids()?;
        for id in [db_fid.as_str(),anchor.marker.id.as_str(),anchor.marker.dir.id.as_str(),anchor.owner.root.id.as_str(),
            anchor.owner.state.id.as_str(),anchor.owner.layout.work.id.as_str(),anchor.owner.layout.work_lock_id.as_str(),
            anchor.owner.layout.state_lock_id.as_str(),anchor.owner.intent.id.as_str(),anchor.owner.draft.database_id.as_str(),
            anchor.config.id.as_str(),anchor.qualification_journal.dir.id.as_str(),anchor.qualification_journal.id.as_str(),
            physical_dir,physical_id]{
            ensure!(valid_fid_v2(id)&&fids.insert(id.to_owned()),"v2 cold cross-role physical alias");
        }
        for i in 0..generation{
            let op=ColdOperationV2::open(&anchor,&parsed,2+i*5,i as u64+1)?;
            ensure!(names.insert(op.scope.session_name.clone())&&ops.insert(op.scope.operation.clone())&&repos.insert(op.scope.repository_id.clone())
                &&fids.insert(op.session.id.clone())&&fids.insert(op.journal.id.clone())&&fids.insert(op.initial_seal.fid.clone())
                &&op.seals.iter().all(|s|fids.insert(s.fid.clone())),"v2 cold cross-operation physical alias");
            operations.push(op);
        }
        let refs:Vec<&str>=names.iter().map(String::as_str).collect();exact_names(&anchor.marker.dir.path,&refs)?;
        let receipt_views:Vec<_>=operations.iter().map(|o|o.receipt_views()).collect();
        let operation_views:Vec<_>=operations.iter().zip(&receipt_views).map(|(o,v)|o.operation_view(v)).collect();
        let expected=ExpectedColdV2{admission_raw:&admission_raw,catalog_created,final_tip:&parsed.rows.last().context("v2 cold terminal reference")?.1,
            operations:&operation_views};
        let uri=immutable_uri(&db.path)?;
        let sql=Connection::open_with_flags(uri.as_str(),OpenFlags::SQLITE_OPEN_READ_ONLY|OpenFlags::SQLITE_OPEN_NO_MUTEX|OpenFlags::SQLITE_OPEN_URI)?;
        sql.execute_batch("PRAGMA query_only=ON;")?;
        let chain=inspect_idle_v2_chain(&sql,&expected)?;drop(sql);
        let out=Self{anchor,db,operations,chain};out.verify_local()?;Ok(out)
    }
    #[doc(hidden)] pub fn verify_local(&self)->Result<()>{
        self.anchor.verify_local_anchor()?;self.db.verify()?;self.db.verify_db_header()?;
        let mut names=vec![INTENT,V2_DB_LEAF];
        for op in &self.operations{names.push(&op.scope.session_name);op.verify()?;}
        exact_names(&self.anchor.marker.dir.path,&names)?;Ok(())
    }
    #[doc(hidden)] pub fn local_chain(&self)->&LocalV2ColdChain{&self.chain}
    #[doc(hidden)] pub fn binding(&self)->&Binding{&self.anchor.binding}
    #[doc(hidden)] pub fn owner_incarnation(&self)->&str{&self.anchor.marker.owner}
    #[doc(hidden)] pub fn remote_epoch(&self)->&str{&self.anchor.marker.epoch}
    #[doc(hidden)] pub fn root_path(&self)->&Path{&self.anchor.owner.root.path}
    pub(crate) fn existing_session(&self,kind:&str,logical:&str,repo:&str)->Result<ReadonlySessionWitness<'_>>{
        self.verify_local()?;
        let op=self.operations.iter().find(|o|o.scope.kind==kind&&o.scope.logical==logical&&o.scope.repository_id==repo)
            .context("v2 cold exact known session missing")?;
        Ok(ReadonlySessionWitness{grant:self,op})
    }
    // No raw Store getter or arbitrary callback. The future typed CF current
    // group verifier is invoked only by a concrete private method in this
    // module after exact local qualification; no caller-supplied closure.
    fn verify_current_census(&self,data_keys:&[String])->Result<()>{
        self.verify_local()?;
        let mut expected=std::collections::BTreeSet::from([OWNER_KEY,self.anchor.qualification.probe_key.as_str()]);
        ensure!(data_keys.len()<=8192,"v2 cold remote key bound");
        for k in data_keys{
            ensure!((k.starts_with("data-pack/")||k.starts_with("data-split/"))&&k.len()<=1024&&expected.insert(k.as_str()),
                "v2 cold remote key scope/duplicate");
        }
        let store=self.anchor.verify_current_anchor()?;
        let expected:Vec<&str>=expected.into_iter().collect();complete_census(&store,&expected)?;
        self.anchor.verify_current_anchor()?;self.verify_local()
    }
}
#[doc(hidden)] pub struct ReadonlySessionWitness<'g>{grant:&'g ReadonlyS3ProcessorGrant,op:&'g ColdOperationV2}
impl ReadonlySessionWitness<'_>{
    pub(crate) fn verify(&self)->Result<()>{self.grant.verify_local()?;self.op.verify()}
    pub(crate) fn binding(&self)->&Binding{self.grant.binding()}
    pub(crate) fn owner_incarnation(&self)->&str{self.grant.owner_incarnation()}
    pub(crate) fn remote_epoch(&self)->&str{self.grant.remote_epoch()}
    pub(crate) fn repository_id(&self)->&str{&self.op.scope.repository_id}
    pub(crate) fn session_path(&self)->&Path{&self.op.session.path}
    pub(crate) fn session_fid(&self)->&str{&self.op.session.id}
    pub(crate) fn kind(&self)->&str{&self.op.scope.kind}
    pub(crate) fn logical(&self)->&str{&self.op.scope.logical}
    pub(crate) fn operation(&self)->&str{&self.op.scope.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.op.scope.plan_digest}
}

#[path="direct_s3_physical_cold_pass_v2.rs"]
mod cold_pass_v2;
pub(crate) use cold_pass_v2::{ReadonlyV2PassReceipt,ReadonlyV2SourceRow};
#[path="direct_s3_physical_projection_v2.rs"]
mod projection_v2;
#[doc(hidden)] pub use projection_v2::{CurrentDirectV2Layout,DirectV2ProjectionAnchor,DirectV2AnchorRole};
