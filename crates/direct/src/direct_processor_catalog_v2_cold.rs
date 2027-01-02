//! Detached local physical-v2 SQL readback component, intended as a child of
//! direct_processor_catalog_v2. The future *read-only* E journal/physical
//! inspector supplies exact verified facts; these value structs are not an
//! active grant and cannot authorize P6 or any filesystem/provider mutation.
//! Existing v1 data-bearing state is not adopted. No replay or settlement.
use super::*;
use std::collections::BTreeMap;

/// Comparison data only from the future independently authenticated physical
/// journal view. Do not deserialize these from an untrusted DB as an owner.
// Canonical SQL bytes derived from the separately verified physical journal
// facts. Not authority: the caller must hold and authenticate the journal,
// owner/probe and exact DB. Do not compare a generic JSON map's key ordering.
#[allow(clippy::too_many_arguments)]
pub(crate) fn canonical_admission_from_physical(created:&PhysicalWitnessRef,binding:&Binding,owner_incarnation:&str,remote_epoch:&str,
    root_fid:&str,catalog_root_fid:&str,catalog_marker_fid:&str,db_fid:&str,qualification_prefix_digest:&str,preadmission:&serde_json::Value)->Result<Vec<u8>>{
    let reference=WitnessRef::from_issued(created)?;
    ensure!(reference.sequence==2&&valid_digest(owner_incarnation)&&valid_digest(remote_epoch)&&valid_digest(qualification_prefix_digest),"v2 cold admission journal sequence/owner");
    let mut ids=BTreeSet::from([reference.journal_id.as_str()]);
    for id in [root_fid,catalog_root_fid,catalog_marker_fid,db_fid]{ensure!(physical_id(id)&&ids.insert(id),"v2 cold admission distinct physical roles");}
    let raw=serde_json::to_vec(preadmission)?;ensure!(!raw.is_empty()&&raw.len()<=16*1024,"v2 cold physical preadmission bound");
    let(policy,split,selection,key_parameters):(Policy,LargeFileSplitPolicyV2,Selection,PublicParameters)=serde_json::from_slice(&raw)?;
    let policy=policy.checked()?;let selection=selection.checked().map_err(|e|anyhow::anyhow!("v2 cold selection: {e:?}"))?;
    ensure!(policy.binding()==binding&&split.binding()==binding&&policy.revision()==1&&split.revision()==1&&key_parameters.scheme==1&&key_parameters.key_version==1&&key_parameters.salt!=[0;32]
        &&serde_json::to_value((&policy,&split,&selection,&key_parameters))?==*preadmission,"v2 cold canonical physical preadmission mismatch");
    let admission=AdmissionV2{binding:binding.clone(),owner_incarnation:owner_incarnation.to_owned(),remote_epoch:remote_epoch.to_owned(),
        root_fid:root_fid.to_owned(),catalog_root_fid:catalog_root_fid.to_owned(),catalog_marker_fid:catalog_marker_fid.to_owned(),db_fid:db_fid.to_owned(),
        qualification_prefix_digest:qualification_prefix_digest.to_owned(),catalog_created:reference,key_parameters,policy,split,selection};
    bytes(&admission)
}
pub(crate) struct ExpectedColdV2<'j>{
    pub admission_raw:&'j [u8],pub catalog_created:&'j PhysicalWitnessRef,
    pub final_tip:&'j PhysicalWitnessRef,pub operations:&'j [ColdJournalOperation<'j>],
}
pub(crate) struct ColdReceiptFile<'j>{pub relative_path:&'j str,pub fid:&'j str,pub bytes:u64,pub digest:&'j str}
pub(crate) struct ColdJournalOperation<'j>{
    pub operation:&'j str,pub plan_digest:&'j str,pub repository_id:&'j str,
    pub session_name:&'j str,pub session_fid:&'j str,
    pub intent_relative_path:&'j str,pub intent_fid:&'j str,pub intent_bytes:u64,pub intent_digest:&'j str,
    pub baseline_fid:&'j str,pub baseline_digest:&'j str,pub receipt_digest:&'j str,
    pub receipt_files:&'j [ColdReceiptFile<'j>],
    pub planned:&'j PhysicalWitnessRef,pub created:&'j PhysicalWitnessRef,pub dispatch:&'j PhysicalWitnessRef,
    pub publication:&'j PhysicalWitnessRef,pub host_ack:&'j PhysicalWitnessRef,
    pub host_generation:u64,pub host_catalog_digest:&'j str,pub host_publication_digest:&'j str,
}

#[doc(hidden)] pub struct LocalV2ColdSource{candidate:Candidate}
impl LocalV2ColdSource{
    #[doc(hidden)] pub fn relative(&self)->&str{&self.candidate.relative}
    #[doc(hidden)] pub fn logical_id(&self)->&str{&self.candidate.logical_id}
    #[doc(hidden)] pub fn physical_id(&self)->&str{&self.candidate.source_id}
    #[doc(hidden)] pub fn size(&self)->u64{self.candidate.size}
    #[doc(hidden)] pub fn hash(&self)->&str{&self.candidate.hash}
}
pub(crate) enum LocalV2ReceiptView { Pack(CommittedPackGenerationReceipt), Split(CommittedSplitV4Receipt) }
#[doc(hidden)] pub struct LocalV2ColdGroup{
    plan:PlanV2,plan_raw:Vec<u8>,plan_digest:String,receipt_raw:Vec<u8>,
    armed:ArmedBindingV2,dispatch:DispatchBindingV2,publication:PublicationBindingV2,
    host_ack:WitnessRef,generation:u64,catalog_digest:String,sources:Vec<LocalV2ColdSource>,
}
impl LocalV2ColdGroup{
    #[doc(hidden)] pub fn operation(&self)->&str{&self.plan.operation}
    #[doc(hidden)] pub fn layout_kind(&self)->&'static str{match self.plan.layout{Layout::Pack=>"pack",Layout::Split=>"split"}}
    pub(crate) fn logical_scope(&self)->&str{&self.plan.logical_scope}
    pub(crate) fn prior_generation(&self)->u64{self.plan.prior_generation}
    pub(crate) fn prior_catalog_digest(&self)->&str{&self.plan.prior_catalog_digest}
    pub(crate) fn directory_id(&self)->Option<&str>{self.plan.directory_id.as_deref()}
    pub(crate) fn parent_id(&self)->Option<&str>{self.plan.parent_id.as_deref()}
    pub(crate) fn policy_revision(&self)->u64{self.plan.policy_revision}
    pub(crate) fn split_revision(&self)->u64{self.plan.split_revision}
    pub(crate) fn split_setting(&self)->Option<SplitSettingV2>{self.plan.split_setting}
    pub(crate) fn crypt_split_recipe(&self)->Option<&SplitWireRecipeV2>{self.plan.crypt_split.as_ref()}
    pub(crate) fn zstd_split_recipe(&self)->Option<&ZstdSplitWireRecipeV2>{self.plan.zstd_split.as_ref()}
    #[doc(hidden)] pub fn repository_id(&self)->&str{&self.plan.repository_id}
    pub(crate) fn session_name(&self)->&str{&self.armed.session_name}
    pub(crate) fn session_fid(&self)->&str{&self.armed.session_fid}
    pub(crate) fn intent_fid(&self)->&str{&self.dispatch.intent_fid}
    #[doc(hidden)] pub fn publication_digest(&self)->&str{&self.publication.verified.digest}
    #[doc(hidden)] pub fn host_ack_digest(&self)->&str{&self.host_ack.digest}
    pub(crate) fn plan_raw(&self)->&[u8]{&self.plan_raw}
    #[doc(hidden)] pub fn plan_digest(&self)->&str{&self.plan_digest}
    #[doc(hidden)] pub fn receipt_raw(&self)->&[u8]{&self.receipt_raw}
    pub(crate) fn typed_receipt(&self)->Result<LocalV2ReceiptView>{verify_receipt_shape(&self.plan,&self.receipt_raw)?;match self.plan.layout{Layout::Pack=>Ok(LocalV2ReceiptView::Pack(canonical(&self.receipt_raw)?)),Layout::Split=>Ok(LocalV2ReceiptView::Split(canonical(&self.receipt_raw)?))}}
    #[doc(hidden)] pub fn generation(&self)->u64{self.generation}
    #[doc(hidden)] pub fn catalog_digest(&self)->&str{&self.catalog_digest}
    #[doc(hidden)] pub fn sources(&self)->&[LocalV2ColdSource]{&self.sources}
}
#[doc(hidden)] pub struct LocalV2ColdChain{admission:AdmissionV2,generation:u64,catalog_digest:String,groups:Vec<LocalV2ColdGroup>}
impl LocalV2ColdChain{
    pub(crate) fn binding(&self)->&Binding{&self.admission.binding}
    pub(crate) fn owner_incarnation(&self)->&str{&self.admission.owner_incarnation}
    pub(crate) fn remote_epoch(&self)->&str{&self.admission.remote_epoch}
    #[doc(hidden)] pub fn db_fid(&self)->&str{&self.admission.db_fid}
    #[doc(hidden)] pub fn qualification_prefix_digest(&self)->&str{&self.admission.qualification_prefix_digest}
    pub(crate) fn key_parameters(&self)->&PublicParameters{&self.admission.key_parameters}
    pub(crate) fn policy(&self)->&Policy{&self.admission.policy}
    pub(crate) fn split(&self)->&LargeFileSplitPolicyV2{&self.admission.split}
    pub(crate) fn selection(&self)->&Selection{&self.admission.selection}
    #[doc(hidden)] pub fn generation(&self)->u64{self.generation}
    #[doc(hidden)] pub fn catalog_digest(&self)->&str{&self.catalog_digest}
    #[doc(hidden)] pub fn groups(&self)->&[LocalV2ColdGroup]{&self.groups}
}
fn canonical<T:Serialize+serde::de::DeserializeOwned>(raw:&[u8])->Result<T>{
    ensure!(!raw.is_empty()&&raw.len()<=MAX_RECORD,"v2 cold raw extent");let v=serde_json::from_slice(raw)?;ensure!(bytes(&v)?==raw,"v2 cold canonical raw mismatch");Ok(v)
}
fn prefix(rows:&BTreeMap<String,(String,String)>)->String{
    let mut h=blake3::Hasher::new();h.update(b"CloudSync/ordinary-direct-processor/catalog-v2\0");
    for(path,(op,seal))in rows{h.update(&(path.len() as u64).to_le_bytes());h.update(path.as_bytes());h.update(op.as_bytes());h.update(seal.as_bytes());}h.finalize().to_hex().to_string()
}
struct Row{path:String,op:String,seal:String,ack:AckV2,plan:PlanV2}
fn snapshot(db:&Connection,expected:&ExpectedColdV2<'_>)->Result<LocalV2ColdChain>{
    let admission:AdmissionV2=canonical(expected.admission_raw)?;
    let created=WitnessRef::from_issued(expected.catalog_created)?;
    ensure!(admission.catalog_created==created&&[&admission.root_fid,&admission.catalog_root_fid,&admission.catalog_marker_fid,&admission.db_fid].into_iter().all(|s|physical_id(s))&&valid_digest(&admission.qualification_prefix_digest)&&valid_digest(&admission.owner_incarnation)&&valid_digest(&admission.remote_epoch)&&admission.key_parameters.scheme==1&&admission.key_parameters.key_version==1&&admission.key_parameters.salt!=[0;32],"v2 cold physical admission data mismatch");
    ensure!(admission.policy.binding()==&admission.binding&&admission.split.binding()==&admission.binding&&admission.policy.revision()==1&&admission.split.revision()==1&&admission.selection.clone().checked().map_err(|e|anyhow::anyhow!("v2 cold selection: {e:?}"))?==admission.selection,"v2 cold canonical policy scope");
    let admission_digest=hash(expected.admission_raw);let(generation,final_seal,count)=meta_v2(db,expected.admission_raw,&admission_digest)?;
    ensure!(generation as usize==expected.operations.len()&&generation<=16,"v2 cold exact journal host ACK count");
    ensure!(db.query_row("SELECT count(*) FROM main.cs_processor_pending_v2",[],|r|r.get::<_,i64>(0))?==0,"v2 cold unresolved pending; HOLD");
    let mut groups:BTreeMap<u64,Vec<Row>>=BTreeMap::new();let mut stmt=db.prepare("SELECT path,operation,row_raw,row_digest FROM main.cs_processor_ack_v2 ORDER BY path LIMIT 129")?;let mut rows=stmt.query([])?;let mut seen=0;
    while let Some(r)=rows.next()?{
        // meta_v2/rowset_digest bounded every dynamic type/extent in this same
        // immutable SQL snapshot before these values are materialized.
        let(path,op,raw,seal):(String,String,Vec<u8>,String)=(r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?);checked_raw(&raw,&seal)?;
        let ack:AckV2=canonical(&raw)?;let plan:PlanV2=canonical(&ack.plan_raw)?;verify_receipt_shape(&plan,&ack.receipt_raw)?;
        ensure!(ack.host_generation>0&&ack.host_generation<=generation&&ack.operation==op&&ack.candidate.relative.to_lowercase()==path,"v2 cold ACK key/gen mismatch");
        seen+=1;ensure!(seen<=MAX_ROWS,"v2 cold row limit");groups.entry(ack.host_generation).or_default().push(Row{path,op,seal,ack,plan});
    }
    ensure!(seen==count&&groups.len() as u64==generation,"v2 cold complete ACK row/gen census");
    let mut prefix_rows=BTreeMap::new();let mut previous=created;let mut operations=BTreeSet::new();let mut repos=BTreeSet::new();let mut fids=BTreeSet::new();let mut logicals=BTreeSet::new();let mut all_paths=BTreeSet::new();let mut total=0u64;let mut out=Vec::new();
    for ((g,group),journal) in groups.into_iter().zip(expected.operations){
        ensure!(!group.is_empty()&&g==out.len() as u64+1&&g==journal.host_generation,"v2 cold host generation gap");
        let first=&group[0];let ack=&first.ack;let plan=&first.plan;
        let planned=WitnessRef::from_issued(journal.planned)?;let created=WitnessRef::from_issued(journal.created)?;let dispatch=WitnessRef::from_issued(journal.dispatch)?;let publication=WitnessRef::from_issued(journal.publication)?;let host_ack=WitnessRef::from_issued(journal.host_ack)?;
        ensure!(planned.follows(&previous)&&created.follows(&planned)&&dispatch.follows(&created)&&publication.follows(&dispatch)&&host_ack.follows(&publication)&&journal.host_publication_digest==publication.digest,"v2 cold physical journal sequence mismatch");
        ensure!(plan.prior_complete==previous&&plan.catalog_created==admission.catalog_created&&plan.admission_digest==admission_digest&&plan.prior_generation==g-1&&plan.prior_catalog_digest==prefix(&prefix_rows)&&plan.policy_revision==1&&plan.split_revision==1&&
            plan.operation==journal.operation&&plan.repository_id==journal.repository_id&&plan.expected_session_name==journal.session_name&&ack.plan_digest==journal.plan_digest&&operations.insert(plan.operation.clone())&&repos.insert(plan.repository_id.clone()),"v2 cold exact plan/owner/predecessor mismatch");
        ensure!(group.len()==plan.sources.len()&&group.iter().all(|r|r.plan==*plan&&r.ack.plan_raw==ack.plan_raw&&r.ack.plan_digest==ack.plan_digest&&r.ack.armed==ack.armed&&r.ack.dispatch==ack.dispatch&&r.ack.publication==ack.publication&&r.ack.receipt_raw==ack.receipt_raw&&r.op==plan.operation),"v2 cold mixed/incomplete ACK group");
        ensure!(ack.armed.planned==planned&&ack.armed.created==created&&ack.armed.session_name==journal.session_name&&ack.armed.session_fid==journal.session_fid&&physical_id(journal.session_fid)&&
            ack.dispatch.witness==dispatch&&ack.dispatch.session_fid==journal.session_fid&&ack.dispatch.intent_relative_path==journal.intent_relative_path&&ack.dispatch.intent_fid==journal.intent_fid&&ack.dispatch.intent_bytes==journal.intent_bytes&&ack.dispatch.intent_digest==journal.intent_digest&&physical_id(journal.intent_fid)&&valid_digest(journal.intent_digest)&&journal.intent_bytes>0&&journal.intent_bytes<=1024*1024&&cloudsync_base::model::valid_path(journal.intent_relative_path),"v2 cold actual session/intent evidence mismatch");
        ensure!(ack.publication.verified==publication&&ack.publication.session_fid==journal.session_fid&&ack.publication.baseline_fid==journal.baseline_fid&&ack.publication.baseline_digest==journal.baseline_digest&&ack.publication.receipt_digest==journal.receipt_digest&&hash(&ack.receipt_raw)==journal.receipt_digest&&ack.publication.receipt_files.len()==journal.receipt_files.len()&&(1..=16).contains(&journal.receipt_files.len()),"v2 cold verified receipt witness mismatch");
        verify_physical_receipt_files(&plan,&ack.dispatch,&ack.publication)?;
        let(mut receipt_paths,mut receipt_fids)=(BTreeSet::new(),BTreeSet::new());
        for (s,j) in ack.publication.receipt_files.iter().zip(journal.receipt_files){ensure!(s.relative_path==j.relative_path&&s.fid==j.fid&&s.bytes==j.bytes&&s.digest==j.digest&&cloudsync_base::model::valid_path(j.relative_path)&&j.relative_path.len()<=512&&physical_id(j.fid)&&j.bytes>0&&j.bytes<=1024*1024*1024&&valid_digest(j.digest)&&receipt_paths.insert(j.relative_path.to_lowercase())&&receipt_fids.insert(j.fid),"v2 cold physical receipt file census mismatch");}
        ensure!(journal.receipt_files.iter().any(|f|f.fid==journal.baseline_fid&&f.digest==journal.baseline_digest),"v2 cold baseline not in receipt census");
        let first_parent=plan.sources[0].relative.rsplit_once('/').map_or("",|(p,_)|p);let mut batch_bytes=0u64;
        for candidate in &plan.sources{
            let path=candidate.relative.to_lowercase();ensure!(candidate.relative.len()<=512&&cloudsync_base::model::valid_path(&candidate.relative)&&physical_id(&candidate.source_id)&&valid_digest(&candidate.hash)&&candidate.size>0&&fids.insert(candidate.source_id.clone())&&logicals.insert(candidate.logical_id.clone())&&all_paths.insert(path.clone())&&group.iter().filter(|r|r.path==path&&r.ack.candidate==*candidate).count()==1&&(if plan.pack_reference_schema==Some(2){valid_digest(&candidate.logical_id)&&candidate.logical_id!="0".repeat(64)&&admission.owner_id("logical",&candidate.relative)?!=candidate.logical_id}else{plan.pack_reference_schema.is_none()&&admission.owner_id("logical",&candidate.relative)?==candidate.logical_id})&&admission.selection.classify(&candidate.relative,false)==Ok(Scope::Include),"v2 cold complete source identity/selection mismatch");
            total=total.checked_add(candidate.size).context("v2 cold pass bytes")?;batch_bytes=batch_bytes.checked_add(candidate.size).context("v2 cold batch bytes")?;ensure!(total<=2*1024*1024*1024,"v2 cold pass byte limit");
            let crypt=plan.crypt_split.is_some();let zstd=plan.zstd_split.is_some();ensure!(!(crypt&&zstd),"v2 cold mixed recipes refused");let e=admission.policy.resolve(&admission.binding,&candidate.relative,true,crypt)?;let setting=admission.split.resolve(&admission.binding,&candidate.relative)?;
            ensure!(e.name==NameMode::Plain&&e.compress==(if zstd{Compression::Zstd}else{Compression::Off})&&e.content_crypt==crypt&&!e.self_preview,"v2 cold explicit content recipe mismatch");
            match plan.layout{Layout::Pack=>ensure!(!crypt&&!zstd&&e.pack&&setting==SplitSettingV2::Off&&candidate.relative.rsplit_once('/').map_or("",|(p,_)|p)==first_parent,"v2 cold Pack policy/parent mismatch"),Layout::Split=>{ensure!(!e.pack&&plan.split_setting==Some(setting),"v2 cold Split policy mismatch");
                let leaf=candidate.relative.rsplit('/').next().context("v2 cold split leaf")?;
                if let Some(recipe)=&plan.crypt_split{recipe.validate_for(setting,candidate.size,leaf)?;}else if let Some(recipe)=&plan.zstd_split{recipe.validate_for(setting,candidate.size,leaf)?;}else{ensure!(supported_raw_split_config(setting,candidate.size,leaf)?.is_some(),"v2 cold unsupported raw Split");}}}
        }
        match plan.layout{Layout::Pack=>{require_pack_plan_policy(&admission.policy,plan.pack_reference_schema)?;ensure!((2..=8).contains(&group.len())&&batch_bytes<=4*1024*1024&&plan.logical_scope==first_parent&&plan.split_setting.is_none()&&plan.repository_id==admission.owner_id("pack",first_parent)?&&plan.directory_id.as_deref()==Some(admission.owner_id("directory",first_parent)?.as_str())&&plan.parent_id.as_deref()==Some(admission.owner_id("parent",first_parent)?.as_str())&&plan.expected_session_name==format!("session-pack-{}",plan.repository_id),"v2 cold Pack aggregate/repository mismatch")},Layout::Split=>ensure!(group.len()==1&&plan.logical_scope==plan.sources[0].relative&&plan.directory_id.is_none()&&plan.parent_id.is_none()&&plan.repository_id==admission.owner_id("split",&plan.logical_scope)?&&plan.expected_session_name==format!("session-split-{}",plan.repository_id),"v2 cold Split repository mismatch")}
        let local=LocalV2ColdGroup{plan:plan.clone(),plan_raw:ack.plan_raw.clone(),plan_digest:ack.plan_digest.clone(),receipt_raw:ack.receipt_raw.clone(),armed:ack.armed.clone(),dispatch:ack.dispatch.clone(),publication:ack.publication.clone(),host_ack:host_ack.clone(),generation:g,catalog_digest:journal.host_catalog_digest.to_owned(),sources:plan.sources.iter().cloned().map(|candidate|LocalV2ColdSource{candidate}).collect()};
        for r in group{ensure!(prefix_rows.insert(r.path,(r.op,r.seal)).is_none(),"v2 cold duplicate prefix row");}
        ensure!(prefix(&prefix_rows)==journal.host_catalog_digest,"v2 cold final HostAck prefix mismatch");previous=host_ack;out.push(local);
    }
    ensure!(previous==WitnessRef::from_issued(expected.final_tip)?&&prefix(&prefix_rows)==final_seal&&prefix_rows.len()==count,"v2 cold terminal journal/catalog crosslink mismatch");
    Ok(LocalV2ColdChain{admission,generation,catalog_digest:final_seal,groups:out})
}

/// Actual read-only local query, not a physical or live remote authority.
/// Caller retains the exact immutable physically held database and journal
/// verification across this consistent snapshot and subsequent remote proof.
pub(crate) fn inspect_idle_v2_chain(db:&Connection,expected:&ExpectedColdV2<'_>)->Result<LocalV2ColdChain>{
    ensure!(db.is_autocommit()&&db.is_readonly(rusqlite::DatabaseName::Main)?&&db.query_row("PRAGMA query_only",[],|r|r.get::<_,i64>(0))?==1,"v2 cold readonly/query-only required");
    let mut tx=db.unchecked_transaction()?;let result=snapshot(&tx,expected);tx.set_drop_behavior(DropBehavior::Ignore);tx.rollback().context("v2 cold snapshot close uncertain")?;result
}
