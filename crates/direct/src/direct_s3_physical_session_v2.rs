// Staged typed v2 operation issuer. This child is linked only when the actual
// host catalog PreparedV2/ArmedV2 and P6 mutation boundary are integrated.
// No unreviewed caller path, digest, deserialized reference or legacy session
// can create an issued operation token.
use super::*;
use crate::direct::direct_processor_catalog::catalog_v2::{PreparedV2,ArmedV2};

#[derive(Clone,Debug,PartialEq,Eq,Serialize)]
struct SessionScopeV2{operation:String,plan_digest:String,repository_id:String,kind:String,logical:String,session_name:String}
impl SessionScopeV2{
    fn from_prepared(prepared:&PreparedV2<'_, '_>,owner:&ActiveS3GrantV2)->Result<Self>{
        prepared.verify_prepared()?;
        let out=Self{operation:prepared.operation().to_owned(),plan_digest:prepared.plan_digest().to_owned(),
            repository_id:prepared.repository_id().to_owned(),kind:prepared.kind().to_owned(),
            logical:prepared.logical_scope().to_owned(),session_name:prepared.session_name().to_owned()};
        ensure!(model::valid_hash(&out.operation)&&model::valid_hash(&out.plan_digest)&&model::valid_hash(&out.repository_id)
            &&matches!(out.kind.as_str(),"pack"|"split")&&out.logical.len()<=512
            &&owner.grant.repository_id(&out.kind,&out.logical)?==out.repository_id
            &&out.session_name==format!("session-{}-{}",out.kind,out.repository_id),
            "v2 prepared session scope mismatch");
        Ok(out)
    }
}
fn historical(owner:&ActiveS3GrantV2,reference:&PhysicalWitnessRef,phase:PhaseV2,fact:&serde_json::Value)->Result<()>{
    owner.verify()?;
    let j=owner.journal.lock().map_err(|_|anyhow::anyhow!("v2 physical journal lock poisoned"))?;
    j.verify_reference(reference)?;
    let parsed=j.verify()?;
    let idx:usize=reference.seq().checked_sub(1).context("v2 operation sequence")?.try_into()?;
    ensure!(parsed.rows.get(idx).is_some_and(|r|r.0==phase&&&r.1==reference)&&parsed.facts.get(idx)==Some(fact),
        "v2 actual historical fact mismatch");
    Ok(())
}

#[doc(hidden)] pub struct SessionPlannedWitness{
    owner:Arc<ActiveS3GrantV2>,scope:SessionScopeV2,reference:PhysicalWitnessRef,fact:serde_json::Value,
}
impl SessionPlannedWitness{
    pub(crate) fn reference(&self)->&PhysicalWitnessRef{&self.reference}
    pub(crate) fn operation(&self)->&str{&self.scope.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.scope.plan_digest}
    pub(crate) fn repository_id(&self)->&str{&self.scope.repository_id}
    pub(crate) fn kind(&self)->&str{&self.scope.kind}
    pub(crate) fn logical(&self)->&str{&self.scope.logical}
    pub(crate) fn verify_current(&self)->Result<()>{historical(&self.owner,&self.reference,PhaseV2::SessionPlanned,&self.fact)}
}
#[doc(hidden)] pub struct SessionCreatedWitness{
    owner:Arc<ActiveS3GrantV2>,scope:SessionScopeV2,reference:PhysicalWitnessRef,fact:serde_json::Value,dir:DirectoryFence,
}
impl SessionCreatedWitness{
    pub(crate) fn reference(&self)->&PhysicalWitnessRef{&self.reference}
    pub(crate) fn operation(&self)->&str{&self.scope.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.scope.plan_digest}
    pub(crate) fn repository_id(&self)->&str{&self.scope.repository_id}
    pub(crate) fn kind(&self)->&str{&self.scope.kind}
    pub(crate) fn logical(&self)->&str{&self.scope.logical}
    pub(crate) fn session_fid(&self)->&str{&self.dir.id}
    pub(crate) fn session_path(&self)->&Path{&self.dir.path}
    pub(crate) fn binding(&self)->&Binding{self.owner.grant.binding()}
    pub(crate) fn owner_incarnation(&self)->&str{self.owner.grant.owner_incarnation()}
    pub(crate) fn remote_epoch(&self)->&str{self.owner.grant.remote_epoch()}
    // Internal P6 session constructor only. The owner witness alone cannot
    // authorize any PUT: actual P6 dispatch uses the separate SQL phase-3 gate.
    pub(crate) fn p6_store(&self)->Result<Store>{self.verify_current()?;self.owner.grant.store()}
    pub(crate) fn issue_p6_dispatch(&self,armed:&ArmedV2<'_, '_, '_>,p6:&P6V2PreparedIntent)->Result<DispatchArmedWitness>{
        self.verify_current()?;
        ensure!(armed.created_witness().reference()==self.reference(),"v2 P6 dispatch different session witness");
        self.owner.issue_dispatch_v2(armed,p6)
    }
    pub(crate) fn verify_current(&self)->Result<()>{
        historical(&self.owner,&self.reference,PhaseV2::SessionCreated,&self.fact)?;
        self.dir.verify()?;security::private_dir(&self.dir.path)?;
        let catalog=&self.owner.grant.catalog;
        ensure!(self.dir.path==catalog.dir.path.join(&self.scope.session_name)&&security::identity(&self.dir.path,true)?==self.dir.id
            &&catalog.sessions.lock().map_err(|_|anyhow::anyhow!("v2 catalog sessions poisoned"))?.get(&self.scope.session_name)==Some(&self.dir.id),
            "v2 held session directory identity changed");
        Ok(())
    }
}
impl ActiveS3GrantV2{
    // Actual F2 PREPARED SQL token required; journal append precedes the
    // CREATE_NEW, actual held session FID precedes its durable created fact.
    // Interrupted between either append/create remains HOLD; no resume.
    pub(crate) fn create_planned_session_v2(self:&Arc<Self>,prepared:&PreparedV2<'_, '_>)->Result<(SessionPlannedWitness,SessionCreatedWitness)>{
        self.verify()?;
        let catalog_created=prepared.catalog_created_witness();
        catalog_created.verify_current()?;
        ensure!(Arc::ptr_eq(self,&catalog_created.owner),"v2 session wrong catalog owner");
        let scope=SessionScopeV2::from_prepared(prepared,self)?;
        let prior=prepared.prior_complete_reference();
        let planned_fact=serde_json::to_value(&scope)?;
        let mut j=self.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        let parsed=j.verify()?;
        let (phase,tip)=parsed.rows.last().context("v2 no completed prior physical witness")?;
        ensure!(matches!(phase,PhaseV2::CatalogCreated|PhaseV2::HostAckCommitted)
            &&tip.journal_id()==prior.0&&tip.seq()==prior.1&&tip.digest()==prior.2
            &&tip.seq()<=77&&absent(&self.grant.catalog.dir.path.join(&scope.session_name))?,
            "v2 stale physical prior/session occupied/operation bound");
        let planned_ref=j.append_fact(PhaseV2::SessionPlanned,planned_fact.clone())?;
        // Existing helper only admits canonical repository-derived session names;
        // caller never supplies a filesystem path. Its in-memory registration
        // is cross-checked against a retained ordinary no-delete DirectoryFence.
        let path=self.grant.create_session_state(&scope.kind,&scope.logical)?;
        let dir=DirectoryFence::open(&path)?;dir.verify()?;security::private_dir(&dir.path)?;
        ensure!(dir.path==self.grant.catalog.dir.path.join(&scope.session_name)
            &&self.grant.catalog.sessions.lock().map_err(|_|anyhow::anyhow!("v2 catalog sessions poisoned"))?.get(&scope.session_name)==Some(&dir.id),
            "v2 newly created session registration changed");
        exact_names(&dir.path,&[])?;
        let created_fact=serde_json::json!({"scope":scope,"planned":planned_ref,"session_fid":dir.id});
        let created_ref=j.append_fact(PhaseV2::SessionCreated,created_fact.clone())?;
        drop(j);
        let planned=SessionPlannedWitness{owner:self.clone(),scope:scope.clone(),reference:planned_ref,fact:planned_fact};
        let created=SessionCreatedWitness{owner:self.clone(),scope,reference:created_ref,fact:created_fact,dir};
        planned.verify_current()?;created.verify_current()?;prepared.verify_prepared()?;
        Ok((planned,created))
    }
}
// Opaque E dispatch witness issued only from the actual P6 private typed
// first-intent constructor plus the actual SQL phase-2 owner token.
use crate::remote_store::direct_s3_pack_split::P6V2PreparedIntent;
const MAX_P6_INTENT:u64=1024*1024;
struct HeldP6IntentV2{parent:DirectoryFence,file:std::sync::Mutex<File>,path:PathBuf,relative:String,fid:String,bytes:u64,digest:String}
impl HeldP6IntentV2{
    fn from_prepared(created:&SessionCreatedWitness,p6:&P6V2PreparedIntent)->Result<Self>{
        created.verify_current()?;p6.verify_before_dispatch()?;
        let role=match created.kind(){"pack"=>"s3-data-pack-journal","split"=>"s3-data-split-journal",_=>anyhow::bail!("v2 intent session kind")};
        let relative=format!("{role}/v2-dispatch-intent.json");
        ensure!(p6.operation()==created.operation()&&p6.plan_digest()==created.plan_digest()&&p6.repository_id()==created.repository_id()
            &&p6.session_fid()==created.session_fid()&&p6.intent_relative_path()==relative
            &&model::valid_hash(p6.intent_digest())&&p6.intent_bytes()>0&&p6.intent_bytes()<=MAX_P6_INTENT,
            "v2 P6 prepared intent/operation mismatch");
        let parent=DirectoryFence::open(&created.session_path().join(role))?;
        ensure!(parent.path==created.session_path().join(role),"v2 P6 intent parent mismatch");
        security::private_dir(&parent.path)?;
        let path=parent.path.join("v2-dispatch-intent.json");
        let named=fs::symlink_metadata(&path)?;resident(&named)?;
        ensure!(named.is_file()&&named.len()==p6.intent_bytes(),"v2 P6 intent named extent");
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let out=Self{parent,file:std::sync::Mutex::new(file),path,relative,
            fid:p6.intent_fid().to_owned(),bytes:p6.intent_bytes(),digest:p6.intent_digest().to_owned()};
        out.verify()?;p6.verify_before_dispatch()?;created.verify_current()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.parent.verify()?;security::private_dir(&self.parent.path)?;
        let mut f=self.file.lock().map_err(|_|anyhow::anyhow!("v2 retained P6 intent lock poisoned"))?;
        let m=fs::symlink_metadata(&self.path)?;resident(&m)?;resident(&f.metadata()?)?;
        ensure!(m.is_file()&&m.len()==self.bytes&&f.metadata()?.len()==self.bytes
            &&security::locked_id(&f)?==self.fid&&security::identity(&self.path,false)?==self.fid,
            "v2 P6 intent identity/extent drift");
        security::private_file_locked(&f)?;security::locked_path_matches(&f,&self.path)?;
        f.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();(&mut *f).take(MAX_P6_INTENT+1).read_to_end(&mut raw)?;
        security::locked_path_matches(&f,&self.path)?;
        ensure!(raw.len() as u64==self.bytes&&digest(&raw)==self.digest&&f.metadata()?.len()==self.bytes,
            "v2 P6 intent bytes drift");Ok(())
    }
}
#[doc(hidden)] pub struct DispatchArmedWitness{
    owner:Arc<ActiveS3GrantV2>,scope:SessionScopeV2,reference:PhysicalWitnessRef,fact:serde_json::Value,
    session_fid:String,session_path:PathBuf,session:DirectoryFence,intent:HeldP6IntentV2,
}
impl DispatchArmedWitness{
    pub(crate) fn reference(&self)->&PhysicalWitnessRef{&self.reference}
    pub(crate) fn operation(&self)->&str{&self.scope.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.scope.plan_digest}
    pub(crate) fn repository_id(&self)->&str{&self.scope.repository_id}
    pub(crate) fn session_fid(&self)->&str{&self.session_fid}
    pub(crate) fn intent_relative_path(&self)->&str{&self.intent.relative}
    pub(crate) fn intent_fid(&self)->&str{&self.intent.fid}
    pub(crate) fn intent_bytes(&self)->u64{self.intent.bytes}
    pub(crate) fn intent_digest(&self)->&str{&self.intent.digest}
    pub(crate) fn verify_current(&self)->Result<()>{
        historical(&self.owner,&self.reference,PhaseV2::DispatchArmed,&self.fact)?;
        self.session.verify()?;security::private_dir(&self.session_path)?;
        ensure!(self.session.path==self.session_path&&self.session.id==self.session_fid
            &&self.session_path==self.owner.grant.catalog.dir.path.join(&self.scope.session_name),
            "v2 retained dispatch session drift");
        // V2 preserves the immutable original intent even after publication;
        // historic prefix inclusion is not used to excuse a replaced file.
        self.intent.verify()
    }
    pub(crate) fn verify_before_dispatch(&self)->Result<()>{self.verify_current()}
}
impl ActiveS3GrantV2{
    pub(crate) fn issue_dispatch_v2(self:&Arc<Self>,armed:&ArmedV2<'_, '_, '_>,p6:&P6V2PreparedIntent)->Result<DispatchArmedWitness>{
        self.verify()?;armed.verify()?;
        let created=armed.created_witness();created.verify_current()?;
        ensure!(Arc::ptr_eq(self,&created.owner),"v2 dispatch wrong session owner");
        let intent=HeldP6IntentV2::from_prepared(created,p6)?;
        let session=DirectoryFence::open(created.session_path())?;
        ensure!(session.id==created.session_fid(),"v2 dispatch session identity changed");
        let mut j=self.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        let parsed=j.verify()?;
        ensure!(parsed.rows.last().is_some_and(|r|r.0==PhaseV2::SessionCreated&&&r.1==created.reference()),
            "v2 dispatch journal not at exact created tip");
        let fact=serde_json::json!({"scope":created.scope,"created":created.reference(),"session_fid":created.session_fid(),
            "intent_relative_path":intent.relative,"intent_fid":intent.fid,"intent_bytes":intent.bytes,"intent_digest":intent.digest});
        // The independently held intent is checked under the journal lock;
        // P6 owner verification stays outside to avoid recursive owner locking.
        intent.verify()?;
        let reference=j.append_fact(PhaseV2::DispatchArmed,fact.clone())?;
        drop(j);
        let out=DispatchArmedWitness{owner:self.clone(),scope:created.scope.clone(),reference,fact,session_fid:created.session_fid().to_owned(),
            session_path:created.session_path().to_owned(),session,intent};
        out.verify_before_dispatch()?;armed.verify()?;p6.verify_before_dispatch()?;
        // No PUT here: caller must consume this witness into exact F2 SQL
        // phase-3 CAS, then provide the resulting opaque gate to P6.
        Ok(out)
    }
}
// Actual independent E receipt holds after P6 naturally returned. No caller
// filenames or bytes: the typed P6 retained set must be complete and exact.
const PACK_V2_RECEIPTS:&[&str]=&["active-pack-body-receipt.json","active-manifest-receipt.json","active-head-dispatched.marker",
    "active-head-receipt.json","latest-baseline.json"];
const SPLIT_V2_RECEIPTS:&[&str]=&["active-split-intent.json","active-split-parts-receipt.json",
    "active-split-head-receipt.json","latest-split-baseline.json"];

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PhysicalReceiptSealV2{relative_path:String,fid:String,bytes:u64,digest:String}
impl PhysicalReceiptSealV2{
    pub(crate) fn relative_path(&self)->&str{&self.relative_path}
    pub(crate) fn fid(&self)->&str{&self.fid}
    pub(crate) fn bytes(&self)->u64{self.bytes}
    pub(crate) fn digest(&self)->&str{&self.digest}
}
struct HeldReceiptFileV2{path:PathBuf,file:std::sync::Mutex<File>}
impl HeldReceiptFileV2{
    fn open(path:PathBuf,seal:&PhysicalReceiptSealV2)->Result<Self>{
        let m=fs::symlink_metadata(&path)?;resident(&m)?;
        let max=if seal.relative_path=="ordinary-processor-cold.bin"{1024*1024*1024}else{MAX_P6_INTENT};
        ensure!(m.is_file()&&m.len()==seal.bytes&&seal.bytes>0&&seal.bytes<=max&&model::valid_hash(&seal.digest),
            "v2 physical receipt named extent");
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        let out=Self{path,file:std::sync::Mutex::new(file)};out.verify(seal)?;Ok(out)
    }
    fn verify(&self,seal:&PhysicalReceiptSealV2)->Result<()>{
        let mut f=self.file.lock().map_err(|_|anyhow::anyhow!("v2 physical receipt lock poisoned"))?;
        let m=fs::symlink_metadata(&self.path)?;resident(&m)?;resident(&f.metadata()?)?;
        security::private_file_locked(&f)?;security::locked_path_matches(&f,&self.path)?;
        ensure!(m.is_file()&&m.len()==seal.bytes&&f.metadata()?.len()==seal.bytes&&security::locked_id(&f)?==seal.fid
            &&security::identity(&self.path,false)?==seal.fid,"v2 physical receipt identity/extent drift");
        f.seek(SeekFrom::Start(0))?;
        let mut h=blake3::Hasher::new();let mut remaining=seal.bytes;let mut buf=vec![0u8;64*1024];
        while remaining>0{
            let n:usize=remaining.min(buf.len() as u64).try_into()?;
            f.read_exact(&mut buf[..n])?;h.update(&buf[..n]);remaining-=n as u64;
        }
        let mut extra=[0u8;1];ensure!(f.read(&mut extra)?==0,"v2 physical receipt trailing bytes");
        security::locked_path_matches(&f,&self.path)?;
        ensure!(h.finalize().to_hex().as_str()==seal.digest&&f.metadata()?.len()==seal.bytes,"v2 physical receipt digest drift");Ok(())
    }
}
fn receipt_roles_v2(kind:&str)->Result<(&'static str,&'static [&'static str])>{
    match kind{"pack"=>Ok(("s3-data-pack-journal",PACK_V2_RECEIPTS)),
        "split"=>Ok(("s3-data-split-journal",SPLIT_V2_RECEIPTS)),_=>anyhow::bail!("v2 receipt session kind")}
}
struct HeldPublicationReceiptsV2{
    kind:String,session:DirectoryFence,journal:DirectoryFence,initial:HeldP6IntentV2,
    seals:Vec<PhysicalReceiptSealV2>,files:Vec<HeldReceiptFileV2>,
}
impl HeldPublicationReceiptsV2{
    fn from_proof(created:&SessionCreatedWitness,proof:&CurrentV2PublicationProof<'_>)->Result<Self>{
        created.verify_current()?;proof.verify_current()?;
        let retained=proof.retained();retained.verify_complete()?;
        let(role,roles)=receipt_roles_v2(created.kind())?;
        let session=DirectoryFence::open(created.session_path())?;
        ensure!(session.id==created.session_fid()&&session.path==created.session_path(),"v2 publication held session identity");
        // Staging temp dirs must have naturally dropped. No unknown names,
        // no cleanup or adoption follows a failed exact membership check.
        if created.kind()=="split"{exact_names(&session.path,&[role,"ordinary-processor-cold.bin"])?;}
        else{exact_names(&session.path,&[role])?;}
        let journal=DirectoryFence::open(&session.path.join(role))?;
        ensure!(journal.path==session.path.join(role),"v2 publication journal path");security::private_dir(&journal.path)?;
        let initial=HeldP6IntentV2::from_prepared(created,retained.initial())?;
        ensure!(retained.files().len()==roles.len(),"v2 publication exact retained role count");
        let mut seals=Vec::new();let mut files=Vec::new();let mut fids=std::collections::BTreeSet::from([initial.fid.clone()]);
        for(item,leaf)in retained.files().iter().zip(roles){
            let relative_path=format!("{role}/{leaf}");
            ensure!(item.relative_path()==relative_path&&fids.insert(item.fid().to_owned()),"v2 retained receipt role or alias");
            let seal=PhysicalReceiptSealV2{relative_path,fid:item.fid().to_owned(),bytes:item.bytes(),digest:item.digest().to_owned()};
            let file=HeldReceiptFileV2::open(journal.path.join(leaf),&seal)?;
            seals.push(seal);files.push(file);
        }
        let baseline=retained.baseline()?;let seal=seals.last().context("v2 publication baseline absent")?;
        ensure!(baseline.relative_path()==seal.relative_path&&baseline.fid()==seal.fid&&baseline.bytes()==seal.bytes
            &&baseline.digest()==seal.digest,"v2 actual baseline witness mismatch");
        match (created.kind(),proof.cold_output()){
            ("split",Some((leaf,fid,bytes,hash)))=>{
                ensure!(leaf=="ordinary-processor-cold.bin"&&fids.insert(fid.to_owned()),"v2 cold output role or alias");
                let seal=PhysicalReceiptSealV2{relative_path:leaf.to_owned(),fid:fid.to_owned(),bytes,digest:hash.to_owned()};
                let file=HeldReceiptFileV2::open(session.path.join(leaf),&seal)?;seals.push(seal);files.push(file);
            }
            ("pack",None)=>(),
            _=>anyhow::bail!("v2 retained cold output proof missing or unexpected"),
        }
        let out=Self{kind:created.kind().to_owned(),session,journal,initial,seals,files};
        out.verify()?;retained.verify_complete()?;proof.verify_current()?;created.verify_current()?;Ok(out)
    }
    fn verify(&self)->Result<()>{
        self.session.verify()?;self.journal.verify()?;security::private_dir(&self.session.path)?;security::private_dir(&self.journal.path)?;
        let(role,roles)=receipt_roles_v2(&self.kind)?;
        let expected_count=if self.kind=="split"{exact_names(&self.session.path,&[role,"ordinary-processor-cold.bin"])?;roles.len()+1}
            else{exact_names(&self.session.path,&[role])?;roles.len()};
        ensure!(self.journal.path==self.session.path.join(role)&&self.initial.parent.path==self.journal.path
            &&self.initial.parent.id==self.journal.id&&self.seals.len()==expected_count&&self.files.len()==expected_count,
            "v2 publication exact held role chain");
        let mut names=vec!["v2-dispatch-intent.json"];names.extend_from_slice(roles);
        exact_names(&self.journal.path,&names)?;
        self.initial.verify()?;
        for((seal,file),leaf)in self.seals.iter().zip(&self.files).zip(roles){
            ensure!(seal.relative_path==format!("{role}/{leaf}")&&file.path==self.journal.path.join(leaf),"v2 receipt path drift");
            file.verify(seal)?;
        }
        if self.kind=="split"{
            let seal=self.seals.last().context("v2 held cold output seal")?;let file=self.files.last().context("v2 held cold output file")?;
            ensure!(seal.relative_path=="ordinary-processor-cold.bin"&&file.path==self.session.path.join(&seal.relative_path),"v2 cold output path drift");
            file.verify(seal)?;
        }
        Ok(())
    }
}
// Actual publication issue requires the F2 opaque current proof, retained
// through SQL settlement and final HostAck. No receipt bytes passed alone.
use crate::direct::direct_processor_dispatch::CurrentV2PublicationProof;
use crate::direct::direct_processor_catalog::catalog_v2::{DispatchArmedV2,CommittedV2};

#[doc(hidden)] pub struct PublicationVerifiedWitness<'p,'s>{
    owner:Arc<ActiveS3GrantV2>,scope:SessionScopeV2,reference:PhysicalWitnessRef,fact:serde_json::Value,
    proof:&'p CurrentV2PublicationProof<'s>,held:Arc<HeldPublicationReceiptsV2>,receipt_digest:String,baseline_index:usize,
}
impl PublicationVerifiedWitness<'_, '_>{
    pub(crate) fn reference(&self)->&PhysicalWitnessRef{&self.reference}
    pub(crate) fn operation(&self)->&str{&self.scope.operation}
    pub(crate) fn plan_digest(&self)->&str{&self.scope.plan_digest}
    pub(crate) fn repository_id(&self)->&str{&self.scope.repository_id}
    pub(crate) fn session_fid(&self)->&str{&self.held.session.id}
    pub(crate) fn baseline_fid(&self)->&str{&self.held.seals[self.baseline_index].fid}
    pub(crate) fn baseline_digest(&self)->&str{&self.held.seals[self.baseline_index].digest}
    pub(crate) fn receipt_digest(&self)->&str{&self.receipt_digest}
    pub(crate) fn receipt_files(&self)->&[PhysicalReceiptSealV2]{&self.held.seals}
    pub(crate) fn verify_current(&self)->Result<()>{
        self.proof.verify_current()?;
        historical(&self.owner,&self.reference,PhaseV2::PublicationVerified,&self.fact)?;
        self.held.verify()?;
        ensure!(self.proof.operation()==self.operation()&&self.proof.plan_digest()==self.plan_digest()
            &&self.proof.repository_id()==self.repository_id()&&self.proof.session_fid()==self.session_fid()
            &&digest(self.proof.receipt_raw())==self.receipt_digest,"v2 actual publication proof changed");
        self.proof.verify_current()
    }
    // F2 actual SQL ACK is separately committed. Its exact readback must be
    // linked before returning final historical completeness. No reconstruction
    // or re-arm in the SQL-to-journal gap.
    pub(crate) fn issue_host_ack(&self,committed:&CommittedV2<'_, '_>)->Result<HostAckWitness>{
        self.verify_current()?;committed.verify_committed()?;
        let c=committed.catalog_created_witness();
        ensure!(Arc::ptr_eq(&self.owner,&c.owner)&&committed.operation()==self.operation()
            &&committed.publication_reference()==(self.reference.journal_id(),self.reference.seq(),self.reference.digest())
            &&committed.publication_digest()==self.reference.digest()&&(1..=16).contains(&committed.generation())
            &&model::valid_hash(committed.catalog_digest()),"v2 committed SQL/publication scope mismatch");
        let generation=committed.generation();let catalog_digest=committed.catalog_digest().to_owned();
        let mut j=self.owner.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        let parsed=j.verify()?;
        ensure!(parsed.rows.last().is_some_and(|r|r.0==PhaseV2::PublicationVerified&&r.1==self.reference)
            &&self.reference.seq()==2+(generation-1)*5+4,"v2 final host ACK journal tip/generation mismatch");
        let fact=serde_json::json!({"scope":self.scope,"publication":self.reference,"session_fid":self.session_fid(),
            "host_generation":generation,"catalog_digest":catalog_digest});
        self.held.verify()?;
        let reference=j.append_fact(PhaseV2::HostAckCommitted,fact.clone())?;drop(j);
        let out=HostAckWitness{owner:self.owner.clone(),operation:self.operation().to_owned(),host_generation:generation,
            catalog_digest,publication_digest:self.reference.digest().to_owned(),reference,fact,held:self.held.clone()};
        self.verify_current()?;committed.verify_committed()?;out.verify_current()?;Ok(out)
    }
}
#[doc(hidden)] pub struct HostAckWitness{
    owner:Arc<ActiveS3GrantV2>,operation:String,host_generation:u64,catalog_digest:String,publication_digest:String,
    reference:PhysicalWitnessRef,fact:serde_json::Value,held:Arc<HeldPublicationReceiptsV2>,
}
impl HostAckWitness{
    pub(crate) fn reference(&self)->&PhysicalWitnessRef{&self.reference}
    pub(crate) fn operation(&self)->&str{&self.operation}
    pub(crate) fn host_generation(&self)->u64{self.host_generation}
    pub(crate) fn catalog_digest(&self)->&str{&self.catalog_digest}
    pub(crate) fn publication_digest(&self)->&str{&self.publication_digest}
    pub(crate) fn verify_current(&self)->Result<()>{
        historical(&self.owner,&self.reference,PhaseV2::HostAckCommitted,&self.fact)?;
        self.held.verify()
    }
}
impl SessionCreatedWitness{
    pub(crate) fn issue_p6_publication<'p,'s>(&self,gate:&DispatchArmedV2<'_, '_, '_>,proof:&'p CurrentV2PublicationProof<'s>)->Result<PublicationVerifiedWitness<'p,'s>>{
        self.verify_current()?;proof.verify_gate(gate)?;
        ensure!(gate.created_witness().reference()==self.reference()&&proof.operation()==self.operation()&&proof.plan_digest()==self.plan_digest()
            &&proof.repository_id()==self.repository_id()&&proof.session_fid()==self.session_fid()
            &&!proof.receipt_raw().is_empty()&&proof.receipt_raw().len()<=128*1024,"v2 actual publication proof scope");
        let dispatch=gate.dispatch_witness();dispatch.verify_current()?;
        let held=Arc::new(HeldPublicationReceiptsV2::from_proof(self,proof)?);
        let(_,roles)=receipt_roles_v2(self.kind())?;let baseline_index=roles.len().checked_sub(1).context("v2 baseline index")?;
        let baseline=held.seals.get(baseline_index).context("v2 held baseline absent")?;
        let receipt_digest=digest(proof.receipt_raw());
        let fact=serde_json::json!({"scope":self.scope,"dispatch":dispatch.reference(),"session_fid":self.session_fid(),
            "baseline_fid":baseline.fid,"baseline_digest":baseline.digest,"receipt_digest":receipt_digest,"receipt_files":held.seals});
        let mut j=self.owner.journal.lock().map_err(|_|anyhow::anyhow!("v2 journal lock poisoned"))?;
        let parsed=j.verify()?;
        ensure!(parsed.rows.last().is_some_and(|r|r.0==PhaseV2::DispatchArmed&&&r.1==dispatch.reference()),
            "v2 publication journal exact dispatch tip required");
        held.verify()?;
        let reference=j.append_fact(PhaseV2::PublicationVerified,fact.clone())?;drop(j);
        let out=PublicationVerifiedWitness{owner:self.owner.clone(),scope:self.scope.clone(),reference,fact,proof,held,receipt_digest,baseline_index};
        out.verify_current()?;proof.verify_gate(gate)?;Ok(out)
    }
}
