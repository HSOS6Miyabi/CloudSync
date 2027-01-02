//! Explicit first-generation ordinary Direct processor entry. A separate
//! freshly qualified local-loopback S3 profile is required; no ordinary legacy
//! index, remote raw files namespace, auto-sync, edits/deletes or replay.
use super::{direct_processor_catalog::{Catalog,Layout},direct_processor_dispatch::{HeldProcessorSource,publish_pack_after_armed,publish_split_after_armed,supported_raw_split_config}};
use cloudsync_base::{allow_roots::{Binding,Scope,Selection},managed_local_security as security,model,processor_policy::{Compression,Effective,NameMode,Policy,Rule}};
use crate::direct_s3_catalog_enrollment::{qualify_owned_loopback_draft,open_existing_qualified_prepublication};
use cloudsync_formats::{large_file_chunk_local::RootLease,large_file_chunk_policy::{LargeFileSplitPolicyV2,SplitRuleV2,SplitSettingV2},large_file_streaming_chunk::{LargeChunkManifestCodecV4,LargeScaleLimits},repository_key_codec::{DataPackKeySuite,PublicParameters}};
use anyhow::{ensure,Context,Result};
use serde::Deserialize;
use std::{collections::{BTreeMap,BTreeSet},fs::{self,File,OpenOptions},io::{Read,Seek,SeekFrom},
    os::windows::fs::{MetadataExt,OpenOptionsExt},path::{Path,PathBuf}};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ};
use zeroize::Zeroizing;

const MAX_PLAN:u64=64*1024;
const MAX_CENSUS:usize=256;
const MAX_SOURCE:u64=1024*1024*1024;
const PACK_LIMIT:u64=4*1024*1024;
const BAD_ATTRS:u32=0x400|0x1000|0x40000|0x400000;
const MASTER_ENV:&str="CLOUDSYNC_DIRECT_PROCESSOR_FIXTURE_MASTER";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InputPlan {schema:u32,selection:Selection,default:Effective,rules:Vec<Rule>,split_rules:Vec<SplitRuleV2>,
    #[serde(default)] reference_pack_schema:Option<u32>,
}
struct PlanLease {path:PathBuf,file:File,id:String,digest:String,size:u64}
impl PlanLease {
    fn open(path:&Path,excluded:&[&Path])->Result<(Self,InputPlan)>{
        let m=security::ordinary(path,false)?;ensure!(m.file_attributes()&BAD_ATTRS==0&&m.len()>0&&m.len()<=MAX_PLAN,"processor plan must be ordinary bounded file");
        let path=path.canonicalize()?;
        for other in excluded {let other=other.canonicalize()?;ensure!(!path.starts_with(&other)&&!other.starts_with(&path),"processor plan overlaps profile/root");}
        let file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&path)?;
        let id=security::locked_id(&file)?;let mut f=file.try_clone()?;f.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();f.take(MAX_PLAN+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==m.len(),"processor plan extent changed");
        let plan:InputPlan=serde_json::from_slice(&raw)?;
        ensure!(plan.schema==1&&plan.reference_pack_schema.is_none_or(|v|v==2)&&plan.rules.len()<=64&&plan.split_rules.len()<=64,"processor plan schema/rule count");
        let lease=Self{path,file,id,digest:blake3::hash(&raw).to_hex().to_string(),size:m.len()};lease.verify()?;Ok((lease,plan))
    }
    fn verify(&self)->Result<()> {
        let m=security::ordinary(&self.path,false)?;let held=self.file.metadata()?;
        ensure!(m.file_attributes()&BAD_ATTRS==0&&held.file_attributes()&BAD_ATTRS==0&&m.len()==self.size&&held.len()==self.size&&security::identity(&self.path,false)?==self.id&&security::locked_id(&self.file)?==self.id,"processor plan changed");
        security::private_file_locked(&self.file)?;security::locked_path_matches(&self.file,&self.path)?;
        let mut f=self.file.try_clone()?;f.seek(SeekFrom::Start(0))?;let mut raw=Vec::new();f.take(MAX_PLAN+1).read_to_end(&mut raw)?;
        ensure!(raw.len() as u64==self.size&&blake3::hash(&raw).to_hex().as_str()==self.digest,"processor plan bytes changed");Ok(())
    }
}
impl InputPlan {
    fn policies(&self,binding:&Binding)->Result<(Policy,LargeFileSplitPolicyV2,Selection)>{
        let selection=self.selection.clone().checked().map_err(|e|anyhow::anyhow!("processor selection: {e:?}"))?;
        let mut policy=Policy::new(binding.clone(),self.default,self.rules.clone())?.for_initial_direct_processor_catalog()?;
        if self.reference_pack_schema==Some(2){
            // Explicit owned fixture format, not enabling history/recycle
            // or permitting real account data operations. Scope is only
            // the fresh independently qualified loopback V2 path below.
            policy=policy.with_recycle(Some(false),cloudsync_base::remote_recycle::RecycleStrategy::MoveToOwnedTrash,cloudsync_base::remote_recycle::RecycleRetention::default())?;
        }
        let split=LargeFileSplitPolicyV2::new(binding.clone(),1,SplitSettingV2::Off,self.split_rules.clone())?;
        Ok((policy,split,selection))
    }
}
fn master()->Result<Zeroizing<String>>{
    let value=Zeroizing::new(std::env::var(MASTER_ENV).map_err(|_|anyhow::anyhow!("explicit owned fixture master required"))?);
    std::env::remove_var(MASTER_ENV);
    ensure!(value.len()==64&&value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"fixture master must be a generated 32-byte hex value");Ok(value)
}

#[derive(Clone,Debug,PartialEq,Eq)]
struct FileObservation{relative:String,size:u64,id:String}
fn census(root:&Path,selection:&Selection)->Result<Vec<FileObservation>>{
    let root_lease=RootLease::open(root)?;
    let mut dirs=vec![(root.to_owned(),String::new(),0usize)];let mut seen=0usize;let mut files=Vec::new();let mut names=BTreeSet::new();
    while let Some((dir,prefix,depth))=dirs.pop(){
        ensure!(depth<=16,"processor census depth limit");root_lease.verify()?;
        let dm=security::ordinary(&dir,true)?;ensure!(dm.file_attributes()&BAD_ATTRS==0,"processor census directory not resident");
        let id=security::identity(&dir,true)?;let lease=model::ordinary_directory_lease(&dir)?;
        ensure!(model::ordinary_handle_identity(&lease,true)?==id&&dir.canonicalize()?==dir,"processor census directory changed");
        for entry in fs::read_dir(&dir)?{
            let entry=entry?;seen+=1;ensure!(seen<=MAX_CENSUS,"processor first-pass census limit");
            let name=entry.file_name().into_string().map_err(|_|anyhow::anyhow!("non-UTF8 processor source name"))?;
            if name.to_ascii_lowercase().starts_with(".cloudsync-"){continue}
            let relative=if prefix.is_empty(){name}else{format!("{prefix}/{name}")};
            ensure!(model::valid_path(&relative)&&names.insert(relative.to_lowercase()),"processor census invalid/duplicate path");
            let scope=selection.classify(&relative,false).map_err(|e|anyhow::anyhow!("processor selection: {e:?}"))?;
            if scope==Scope::Exclude{continue}
            let path=entry.path();let m=fs::symlink_metadata(&path)?;
            ensure!(m.file_attributes()&BAD_ATTRS==0&&!m.file_type().is_symlink(),"selected source not ordinary resident; HOLD entire pass");
            if m.is_dir(){dirs.push((path,relative,depth+1));}
            else {ensure!(m.is_file()&&scope==Scope::Include,"selected source type/scope conflict");files.push(FileObservation{relative,size:m.len(),id:security::identity(&path,false)?});}
        }
        ensure!(security::identity(&dir,true)?==id&&model::ordinary_handle_identity(&lease,true)?==id,"processor census parent changed");
    }
    root_lease.verify()?;files.sort_by(|a,b|a.relative.cmp(&b.relative));Ok(files)
}
fn validate_policy_targets(root:&Path,policy:&Policy,split:&LargeFileSplitPolicyV2)->Result<()> {
    use cloudsync_base::processor_policy::Kind;
    for (kind,relative) in policy.rules().iter().map(|r|(r.kind,r.path.as_str())).chain(split.rules().iter().map(|r|(r.kind,r.path.as_str()))){
        ensure!(model::valid_path(relative)&&!relative.split('/').any(|p|p.starts_with(".cloudsync-")),"reserved processor policy target");
        let mut path=root.to_owned();let parts=relative.split('/').collect::<Vec<_>>();
        for (i,p) in parts.iter().enumerate(){
            path.push(p);
            // Policy rules are normalized case-insensitively; canonical actual
            // spelling is not an admission claim for a nonexistent target.
            match fs::symlink_metadata(&path){
                Ok(m)=>{ensure!(m.file_attributes()&BAD_ATTRS==0&&!m.file_type().is_symlink()&&path.canonicalize()?.starts_with(root),"processor policy target escaped root");
                    if i+1==parts.len(){ensure!((kind==Kind::Directory&&m.is_dir())||(kind==Kind::File&&m.is_file()),"processor policy target kind mismatch");}else{ensure!(m.is_dir(),"processor policy target ancestor not directory");}},
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>break,
                Err(e)=>return Err(e.into()),
            }
        }
    }
    Ok(())
}
fn route(policy:&Policy,split:&LargeFileSplitPolicyV2,binding:&Binding,f:&FileObservation)->Result<Option<Layout>>{
    let e=match policy.resolve(binding,&f.relative,true,false){Ok(e)=>e,Err(cloudsync_base::processor_policy::Error::MissingKey)=>return Ok(None),Err(e)=>return Err(e.into())};
    if e.name!=NameMode::Plain||e.compress!=Compression::Off||e.content_crypt||e.self_preview||f.size==0||f.size>MAX_SOURCE{return Ok(None)}
    let setting=split.resolve(binding,&f.relative)?;
    if e.pack&&setting==SplitSettingV2::Off&&f.size<=PACK_LIMIT{return Ok(Some(Layout::Pack))}
    if !e.pack&&supported_raw_split_config(setting,f.size,f.relative.rsplit('/').next().context("split leaf")?)?.is_some(){return Ok(Some(Layout::Split))}
    Ok(None)
}

/// Public only through the explicit CLI branch. The actual active grant is
/// fixture-limited and fresh-only; this function does not enter the legacy
/// Direct engine, reuse old state, read real account credentials or register UI.
pub fn run(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,reviewed:&str,plan_path:&Path)->Result<()> {
    run_scoped(root,state,storage,journal_state,catalog_state,None,false,None,reviewed,plan_path)
}
/// Explicit fresh physical v2 only. Existing v1 state is never upgraded and
/// data-bearing read-only reopen remains a separately qualified future entry.
pub fn run_v2(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,plan_path:&Path)->Result<()> {
    run_scoped(root,state,storage,journal_state,catalog_state,Some(physical_state),false,None,reviewed,plan_path)
}
pub fn run_crypt_split_v2(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,plan_path:&Path)->Result<()> {
    run_scoped(root,state,storage,journal_state,catalog_state,Some(physical_state),true,None,reviewed,plan_path)
}
pub fn run_zstd_split_v2(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,
    compression_stage:&Path,reviewed:&str,plan_path:&Path)->Result<()>{
    run_scoped(root,state,storage,journal_state,catalog_state,Some(physical_state),false,Some(compression_stage),reviewed,plan_path)
}
fn route_zstd_split(policy:&Policy,split:&LargeFileSplitPolicyV2,binding:&Binding,f:&FileObservation)->Result<Option<Layout>>{
    use cloudsync_formats::large_file_chunk_policy::SplitFormatV2;
    let e=policy.resolve(binding,&f.relative,true,false)?;
    if e.name!=NameMode::Plain||e.compress!=Compression::Zstd||e.content_crypt||e.pack||e.self_preview||f.size==0||f.size>MAX_SOURCE{return Ok(None)}
    let setting=split.resolve(binding,&f.relative)?;
    let SplitSettingV2::Configured{format:SplitFormatV2::RcloneSimpleJson,threshold_bytes,part_bytes}=setting else{return Ok(None)};
    if part_bytes<4*1024*1024||part_bytes>64*1024*1024||threshold_bytes<part_bytes{return Ok(None)}
    Ok(Some(Layout::Split))
}
fn route_crypt_split(policy:&Policy,split:&LargeFileSplitPolicyV2,binding:&Binding,f:&FileObservation)->Result<Option<Layout>>{
    use super::direct_processor_dispatch::supported_crypt_split_config;
    let e=policy.resolve(binding,&f.relative,true,true)?;
    if e.name!=NameMode::Plain||e.compress!=Compression::Off||!e.content_crypt||e.pack||e.self_preview{return Ok(None)}
    let setting=split.resolve(binding,&f.relative)?;let leaf=f.relative.rsplit('/').next().context("v2 crypt logical leaf")?;
    Ok(supported_crypt_split_config(setting,f.size,leaf)?.map(|_|Layout::Split))
}
fn run_scoped(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:Option<&Path>,crypt:bool,zstd:Option<&Path>,reviewed:&str,plan_path:&Path)->Result<()> {
    ensure!(!(crypt&&zstd.is_some())&&(zstd.is_none()||physical_state.is_some()),"explicit Zstd physical-v2 only");
    ensure!(reviewed.len()==64&&reviewed.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"processor reviewed scope digest required");
    let root=root.canonicalize()?;let root_lease=RootLease::open(&root)?;
    let mut excluded=vec![root.as_path(),state,journal_state,catalog_state];
    if let Some(physical)=physical_state{excluded.push(physical);}
    if let Some(stage)=zstd{excluded.push(stage);}
    let (plan_lease,input)=PlanLease::open(plan_path,&excluded)?;
    ensure!(input.reference_pack_schema.is_none()||physical_state.is_some()&&!crypt&&zstd.is_none(),"explicit reference Pack fixture requires fresh raw physical-v2 route");
    let secret=master()?;
    // Local planning only, before any provider qualification. The provisional
    // binding never grants access, and real bound policies are rebuilt later.
    let local_binding=Binding::new("direct-s3-local-review",reviewed,"owned-plan").map_err(|_|anyhow::anyhow!("processor reviewed scope invalid"))?;
    let (local_policy,local_split,selection)=input.policies(&local_binding)?;
    validate_policy_targets(&root,&local_policy,&local_split)?;
    let observed=census(&root,&selection)?;
    let mut pack:BTreeMap<String,Vec<HeldProcessorSource>>=BTreeMap::new();let mut split=Vec::new();let mut held=Vec::new();let mut total=0u64;
    for f in &observed {
        let selected=if crypt{route_crypt_split(&local_policy,&local_split,&local_binding,f)?}else if zstd.is_some(){route_zstd_split(&local_policy,&local_split,&local_binding,f)?}else{route(&local_policy,&local_split,&local_binding,f)?};
        let Some(layout)=selected else{held.push(f.relative.clone());continue};
        total=total.checked_add(f.size).context("processor pass size overflow")?;ensure!(total<=2*MAX_SOURCE,"processor first-pass byte limit");
        let source=if zstd.is_some(){HeldProcessorSource::capture_shared(&root,&f.relative,&selection,false)?}
            else{HeldProcessorSource::capture(&root,&f.relative,&selection,false)?};
        ensure!(source.size()==f.size&&source.physical_id()==f.id,"processor source changed after census");
        match layout{Layout::Pack=>pack.entry(f.relative.rsplit_once('/').map_or("",|(p,_)|p).to_owned()).or_default().push(source),Layout::Split=>split.push(source)}
    }
    pack.retain(|_,group|{let eligible=(2..=8).contains(&group.len())&&group.iter().map(HeldProcessorSource::size).sum::<u64>()<=PACK_LIMIT;if !eligible{held.extend(group.iter().map(|s|s.relative().to_owned()));}eligible});
    ensure!(pack.len()+split.len()<=16,"processor first-pass operation limit");
    ensure!(!pack.is_empty()||!split.is_empty(),"no eligible processor layout; HOLD without provider qualification");
    if input.reference_pack_schema.is_some(){ensure!(!pack.is_empty()&&split.is_empty()&&held.is_empty(),"explicit reference Pack fixture requires complete Pack-only selection; HOLD before provider qualification");}
    ensure!(!crypt||physical_state.is_some()&&pack.is_empty()&&split.len()==1,"explicit v2 first crypt Split requires one eligible primary and no Pack; HOLD without provider qualification");
    ensure!(zstd.is_none()||physical_state.is_some()&&pack.is_empty()&&split.len()==1,"explicit v2 first Zstd Split requires one eligible source and no Pack; HOLD without provider qualification");
    ensure!(census(&root,&selection)?==observed,"processor selected census changed before qualification");
    plan_lease.verify()?;root_lease.verify()?;
    if let Some(physical)=physical_state{
        let stage_root=if let Some(requested)=zstd{
            ensure!(requested.is_absolute(),"v2 Zstd stage requires absolute path");
            let meta=security::ordinary(requested,true)?;
            ensure!(meta.file_attributes()&BAD_ATTRS==0,"v2 Zstd stage must be ordinary resident");
            let canonical=requested.canonicalize()?;
            ensure!(security::identity(requested,true)?==security::identity(&canonical,true)?,
                "v2 Zstd stage canonical physical identity drift");
            Some(canonical)
        }else{None};
        let zstd_stage=if let Some(stage_root)=stage_root.as_deref(){
            let source=&split[0];let setting=local_split.resolve(&local_binding,source.relative())?;
            let stage=super::direct_processor_dispatch::HeldZstdSplitStageV2::prepare(source,stage_root,
                &[state,storage,journal_state,catalog_state,physical,plan_path],setting)?;
            plan_lease.verify()?;root_lease.verify()?;
            ensure!(census(&root,&selection)?==observed,"v2 Zstd selected census changed after staging");
            stage.verify()?;Some(stage)
        }else{None};
        return run_fresh_v2(&root,state,storage,journal_state,catalog_state,physical,reviewed,&input,&plan_lease,&root_lease,&secret,&observed,&pack,&split,held,crypt,zstd_stage.as_ref());
    }
    let fresh=qualify_owned_loopback_draft(&root,state,storage,journal_state,catalog_state,reviewed,true)?;
    // Real read-only prepublication reopen. Only the complete qualified
    // journal/owner/probe with no existing sessions is admitted; no rearm.
    let initial_scope=fresh.qualification_digest()?;fresh.verify()?;drop(fresh);
    let grant=open_existing_qualified_prepublication(&root,state,storage,journal_state,catalog_state,reviewed,true)?;
    ensure!(grant.qualification_digest()?==initial_scope,"processor prepublication qualification changed");
    ensure!(grant.root_path()?==root,"processor grant workspace mismatch");
    let (policy,split_policy,selection)=input.policies(grant.binding())?;
    ensure!(census(&root,&selection)?==observed,"processor selected census changed before catalog");
    let params=PublicParameters::generate(1)?;
    let codec=DataPackKeySuite::new(&secret,&params,grant.binding(),false)?;
    let mut catalog=Catalog::create(grant,policy,split_policy,selection,params)?;
    let mut packed_files=0usize;let mut split_files=0usize;
    for group in pack.values(){
        plan_lease.verify()?;root_lease.verify()?;ensure!(census(&root,catalog.selection())?==observed,"processor selected census changed before Pack arm");
        let refs=group.iter().collect::<Vec<_>>();let armed=catalog.arm(Layout::Pack,&refs)?;
        let verified=publish_pack_after_armed(&armed,&refs,&codec)?;armed.settle_pack(verified)?;packed_files+=group.len();
    }
    for source in &split{
        plan_lease.verify()?;root_lease.verify()?;ensure!(census(&root,catalog.selection())?==observed,"processor selected census changed before Split arm");
        let repo=catalog.grant().repository_id("split",source.relative())?;
        let manifest=LargeChunkManifestCodecV4::new(&secret,catalog.key_parameters(),catalog.grant().binding(),&repo)?;
        let armed=catalog.arm(Layout::Split,&[source])?;
        let verified=publish_split_after_armed(&armed,source,LargeScaleLimits::standard_large(),&manifest)?;armed.settle_split(verified)?;split_files+=1;
    }
    plan_lease.verify()?;root_lease.verify()?;
    ensure!(census(&root,catalog.selection())?==observed,"processor final selected census changed; committed rows retained");
    println!("PROCESSOR SYNC {}",serde_json::json!({"scope":"owned_loopback_s3_fresh_once_raw_content","packed_files":packed_files,"split_files":split_files,"held_paths":held,"legacy_raw_fallback":false,"ordinary_automatic":false,"prepublication_reopen_verified":true,"restart_supported":false}));
    Ok(())
}


#[allow(clippy::too_many_arguments)]
fn run_fresh_v2(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,reviewed:&str,input:&InputPlan,
    plan_lease:&PlanLease,root_lease:&RootLease,secret:&str,observed:&[FileObservation],pack:&BTreeMap<String,Vec<HeldProcessorSource>>,
    split:&[HeldProcessorSource],held:Vec<String>,crypt:bool,zstd:Option<&super::direct_processor_dispatch::HeldZstdSplitStageV2<'_>>)->Result<()>{
    use super::direct_processor_catalog::catalog_v2::CatalogV2;
    use super::direct_processor_dispatch::{publish_pack_v2_after_armed,publish_split_v2_after_armed,publish_crypt_split_v2_after_armed,publish_zstd_split_v2_after_armed};
    use crate::direct_s3_catalog_enrollment::qualify_owned_loopback_v2;
    if let Some(stage)=zstd{stage.verify()?;}
    let grant=qualify_owned_loopback_v2(root,state,storage,journal_state,catalog_state,physical_state,reviewed,true)?;
    ensure!(grant.root_path()?==root,"v2 processor grant workspace mismatch");
    let(policy,split_policy,selection)=input.policies(grant.binding())?;
    ensure!(census(root,&selection)?==observed,"v2 selected census changed before catalog");
    let params=PublicParameters::generate(1)?;let codec=DataPackKeySuite::new(secret,&params,grant.binding(),false)?;
    let(created,file)=grant.create_catalog_v2(policy.clone(),split_policy.clone(),selection.clone(),params.clone())?;
    let mut catalog=CatalogV2::initialize(&created,file,policy,split_policy,selection.clone(),params.clone())?;
    let mut packed_files=0usize;let mut split_files=0usize;
    for group in pack.values(){
        plan_lease.verify()?;root_lease.verify()?;ensure!(census(root,&selection)?==observed,"v2 selected census changed before Pack prepare");
        let refs=group.iter().collect::<Vec<_>>();
        let prepared=if input.reference_pack_schema==Some(2){catalog.prepare_initial_reference_pack(&refs)?}else{catalog.prepare(Layout::Pack,&refs)?};
        let(planned,session)=grant.create_planned_session_v2(&prepared)?;let armed=prepared.arm_session(&planned,&session)?;
        let(gate,proof)=publish_pack_v2_after_armed(armed,&refs,&codec)?;
        let witness=session.issue_p6_publication(&gate,&proof)?;
        let committed=gate.settle(&witness,proof.receipt_raw())?;let last=witness.issue_host_ack(&committed)?;
        committed.complete(last)?;packed_files+=group.len();
    }
    for source in split{
        plan_lease.verify()?;root_lease.verify()?;ensure!(census(root,&selection)?==observed,"v2 selected census changed before Split prepare");
        let repo=grant.repository_id("split",source.relative())?;
        let manifest=LargeChunkManifestCodecV4::new(secret,&params,grant.binding(),&repo)?;
        let prepared=if crypt{catalog.prepare_crypt_split(source)?}else if let Some(stage)=zstd{catalog.prepare_zstd_split(source,stage)?}else{catalog.prepare(Layout::Split,&[source])?};
        let(planned,session)=grant.create_planned_session_v2(&prepared)?;let armed=prepared.arm_session(&planned,&session)?;
        let(gate,proof)=if crypt{publish_crypt_split_v2_after_armed(armed,source,&manifest,secret)?}else if let Some(stage)=zstd{publish_zstd_split_v2_after_armed(armed,source,&manifest,stage)?}else{publish_split_v2_after_armed(armed,source,&manifest)?};
        let witness=session.issue_p6_publication(&gate,&proof)?;
        let committed=gate.settle(&witness,proof.receipt_raw())?;let last=witness.issue_host_ack(&committed)?;
        committed.complete(last)?;split_files+=1;
    }
    plan_lease.verify()?;root_lease.verify()?;ensure!(census(root,&selection)?==observed,"v2 final selected census changed; durable evidence retained");
    let(generation,rows,catalog_digest)=catalog.verify_finished_pass()?;
    ensure!(generation==((pack.len()+split.len()) as u64)&&rows==packed_files+split_files,"v2 exact pass ACK census mismatch");
    if let Some(stage)=zstd{
        stage.verify()?;
        println!("PROCESSOR SYNC {}",serde_json::json!({"scope":"owned_loopback_s3_fresh_once_zstd_split_physical_v2","packed_files":packed_files,
            "split_files":split_files,"held_paths":held,"host_generation":generation,"ack_rows":rows,"catalog_digest":catalog_digest,
            "content_crypt":false,"name_encryption":false,"compression":"zstd","physical_journal_ack_verified":true,"legacy_raw_fallback":false,
            "ordinary_automatic":false,"prepublication_reopen_verified":false,"restart_supported":false}));return Ok(());
    }
    if crypt{
        println!("PROCESSOR SYNC {}",serde_json::json!({"scope":"owned_loopback_s3_fresh_once_content_crypt_split_physical_v2","packed_files":packed_files,
            "split_files":split_files,"held_paths":held,"host_generation":generation,"ack_rows":rows,"catalog_digest":catalog_digest,
            "content_crypt":true,"name_encryption":false,"compression":false,"physical_journal_ack_verified":true,"legacy_raw_fallback":false,
            "ordinary_automatic":false,"prepublication_reopen_verified":false,"restart_supported":false}));return Ok(());
    }
    if input.reference_pack_schema==Some(2){
        println!("PROCESSOR SYNC {}",serde_json::json!({"scope":"owned_loopback_s3_fresh_once_reference_pack_physical_v2","reference_pack_schema":2,"packed_files":packed_files,
            "split_files":split_files,"held_paths":held,"host_generation":generation,"ack_rows":rows,"catalog_digest":catalog_digest,
            "physical_journal_ack_verified":true,"legacy_raw_fallback":false,"ordinary_automatic":false,"history_recycle_lifecycle_active":false,"restart_supported":false}));return Ok(());
    }
    println!("PROCESSOR SYNC {}",serde_json::json!({"scope":"owned_loopback_s3_fresh_once_raw_content_physical_v2","packed_files":packed_files,
        "split_files":split_files,"held_paths":held,"host_generation":generation,"ack_rows":rows,"catalog_digest":catalog_digest,
        "physical_journal_ack_verified":true,"legacy_raw_fallback":false,"ordinary_automatic":false,"prepublication_reopen_verified":false,"restart_supported":false}));
    Ok(())
}


/// Explicit existing physical-v2 read-only verification. No V1 adoption,
/// local output, provider mutation or automatic write replay. The actual
/// issuer must reconstruct and hold the complete local chain before the
/// selected source leases and restricted concrete P6 verifier are invoked.
pub fn inspect_physical_v2(root:&Path,state:&Path,storage:&Path,journal_state:&Path,catalog_state:&Path,physical_state:&Path,scope_digest:&str,inspect:bool)->Result<()> {
    use crate::direct_s3_catalog_enrollment::ReadonlyS3ProcessorGrant;
    use super::direct_processor_dispatch::ColdV2HeldSelection;
    ensure!(inspect&&scope_digest.len()==64&&scope_digest.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),"explicit reviewed v2 readonly scope required");
    // The existing synthetic fixture master is process-local, never argv or
    // output. Local physical/SQL checks and all exact source holds precede any
    // remote Store construction inside the actual restricted pass verifier.
    let secret=master()?;
    let grant=ReadonlyS3ProcessorGrant::open(root,state,storage,journal_state,catalog_state,physical_state,scope_digest,true)?;
    let held=ColdV2HeldSelection::open(&grant)?;
    let receipt=grant.verify_current_pass(&held,&secret)?;
    held.verify()?;grant.verify_local()?;
    println!("PROCESSOR INSPECT {}",serde_json::to_string(&receipt)?);Ok(())
}

#[cfg(test)]
mod fixed_native_v2_admission_tests{
    use super::*;
    #[test]
    fn explicit_fixed_v2_input_cannot_select_compat_before_source_or_provider_write()->Result<()>{
        let temp=tempfile::tempdir()?;let outer=temp.path().canonicalize()?;
        let root=outer.join("root");let state=outer.join("state");let journal=outer.join("journal");let catalog=outer.join("catalog");
        let physical=outer.join("physical");let plan_dir=outer.join("plan");
        for dir in [&root,&state,&journal,&catalog,&physical,&plan_dir]{security::create_private(dir)?;}
        let source=root.join("source.bin");fs::write(&source,b"owned source sentinel")?;
        let plan=plan_dir.join("input.json");
        let raw=serde_json::json!({"schema":1,"selection":{"mode":"only","value":["source.bin"]},
            "default":Effective::default(),"rules":[],"split_rules":[],"checksum_compatibility":"rclone_md5_open_list_sha256"});
        {let mut file=security::open_move_locked(&plan,true)?;std::io::Write::write_all(&mut file,&serde_json::to_vec(&raw)?)?;file.sync_all()?;}
        // No usable storage config or master is needed: the real explicit
        // entry must reject the unsupported input while parsing the plan,
        // before even admitting the source or qualifying a provider.
        let error=run_v2(&root,&state,&outer.join("never-created-storage.json"),&journal,&catalog,&physical,&"a".repeat(64),&plan).unwrap_err();
        let detail=format!("{error:#}");assert!(detail.contains("unknown field")&&detail.contains("checksum_compatibility"),"wrong rejection: {detail}");
        assert_eq!(fs::read(&source)?,b"owned source sentinel");
        assert_eq!(fs::read_dir(&root)?.count(),1);
        for dir in [&state,&journal,&catalog,&physical]{assert_eq!(fs::read_dir(dir)?.count(),0);}
        Ok(())
    }
}
