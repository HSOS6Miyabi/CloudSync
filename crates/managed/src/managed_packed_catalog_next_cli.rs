//! Explicit second generation for the existing authenticated one-folder batch.
//! New leaves require a fresh user-supplied prior catalog/baseline receipt.
//! Original profile and selection remain immutable; a separate sealed revision2
//! authorizes only the new held leaves. No auto-discovery, ordinary/V1 adoption,
//! replacement, retry, garbage collection, or raw singleton fallback.
#[path="managed_packed_catalog_scheduler.rs"] mod scheduler;
#[path="managed_packed_catalog_replacement_cli.rs"] pub(crate) mod replacement_cli;
#[cfg(test)]
#[path="managed_packed_catalog_scheduler_replacement.rs"] mod scheduler_replacement;
use super::*;
use super::super::super::next::{NextScope,NextSourceOwner,NextSelectedOwner,reviewed_selection};
const NEXT_PROFILE:&str="packed-next-profile-sealed";
const NEXT_PROFILE_DOMAIN:&str="packed-data-explicit-folder-next-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct NextProfile{schema:u32,prior_profile_digest:String,scope:NextScope,sources:Vec<SourceWitness>,#[serde(default,skip_serializing_if="Option::is_none")]scheduler_pin:Option<scheduler::SchedulerPin>,#[serde(default,skip_serializing_if="Vec::is_empty")]scheduler_pending:Vec<SourceWitness>}
type OpenedPrior=(Public,CatalogKey,BatchProfile,BatchAuthority,String);
fn open_prior(state:&Path,m:&str)->Result<OpenedPrior>{
    ensure!(cfg!(test),"registered CloudSync family route required");open_prior_bound(state,m,None)
}
fn open_prior_bound(state:&Path,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<OpenedPrior>{
    if let Some(f)=&family{ensure!(f.existing_layout()?==state,"packed prior owner state differs");}else{ensure!(cfg!(test),"registered CloudSync family route required");}
    let state=security::existing_dir(state)?;let _lease=RootLease::open(&state)?;let(lock,lock_id)=state_lock(&state,false)?;
    let wire=read_held(&state.join(PUBLIC))?;let public:Public=serde_json::from_slice(&wire)?;ensure!(public.schema==1&&digest(&public.repo_id)&&public.parameters.key_version==1,"packed next public profile invalid");
    let key=CatalogKey::new(m,&public.parameters,&public.binding,&public.repo_id)?;let sealed=read_held(&state.join(SEALED))?;let p:BatchProfile=key.open(BATCH_DOMAIN,"first",&sealed)?;
    ensure!(p.schema==1&&p.public==public&&p.state==state,"packed next requires the exact original folder-batch profile");
    let a=BatchAuthority::new_with_family(family,p.workspace.clone(),state,p.repository.clone(),p.folder.clone(),&public,p.selected.clone(),lock,lock_id)?;a.pin(&p,&wire,&sealed)?;Ok((public,key,p,a,hash(&sealed)))
}
fn validate_new(base:&BatchAuthority,rows:&[SourceWitness])->Result<()>{let mut paths:BTreeSet<String>=base.selected.iter().map(|(p,_)|p.to_ascii_lowercase()).collect();let mut ids:BTreeSet<String>=base.selected.iter().map(|(_,id)|id.clone()).collect();let mut physical=BTreeSet::new();let mut total=0u64;ensure!((2..=32).contains(&rows.len()),"packed next requires 2–32 new leaves");for s in rows{ensure!(valid_batch_path(&s.path)&&s.path.strip_prefix(&format!("{}/",base.folder)).is_some_and(valid_leaf)&&paths.insert(s.path.to_ascii_lowercase())&&digest(&s.logical_id)&&ids.insert(s.logical_id.clone())&&digest(&s.digest)&&!s.physical_id.is_empty()&&physical.insert(&s.physical_id)&&s.bytes<=immutable_pack::MAX_RECORD as u64,"packed next alias, path or source identity");total=total.checked_add(s.bytes).context("packed next size overflow")?;}ensure!(total<=MAX_BATCH_LOGICAL,"packed next aggregate extent");Ok(())}
struct NextAuthority{base:BatchAuthority,profile:NextProfile,pin:RefCell<Option<(String,String)>>,scheduler:Option<scheduler::SchedulerFence>}
impl NextAuthority{
    fn new(base:BatchAuthority,profile:NextProfile,prior_digest:&str)->Result<Self>{validate_new(&base,&profile.sources)?;if !profile.scheduler_pending.is_empty(){ensure!(profile.scheduler_pin.is_some(),"pending scheduler scope unqualified");let mut all=profile.sources.clone();all.extend(profile.scheduler_pending.iter().cloned());validate_new(&base,&all)?;}ensure!(profile.schema==1&&profile.prior_profile_digest==prior_digest&&digest(prior_digest)&&profile.scope.repo_id==base.repo&&profile.scope.binding_id==cloudsync_formats::repository_key_codec::pack_binding(&base.binding)?&&profile.scope.revision==2&&profile.scope.selection_digest==reviewed_selection(2,&profile.sources)?&&digest(&profile.scope.prior_catalog_digest)&&digest(&profile.scope.prior_baseline_digest),"packed next profile scope mismatch");Ok(Self{base,profile,pin:RefCell::new(None),scheduler:None})}
    fn current(&self)->Result<()>{self.base.current()?;if let Some(pin)=self.profile.scheduler_pin.as_ref(){ensure!(pinned(&self.base.state.join(scheduler::SCHEDULER_PROFILE))?==(pin.file_id.clone(),pin.digest.clone()),"packed scheduler durable opt-in changed");}if let Some(s)=&self.scheduler{s.check()?;}if let Some(pin)=self.pin.borrow().as_ref(){ensure!(pinned(&self.base.state.join(NEXT_PROFILE))?==*pin,"packed next sealed profile changed");}Ok(())}
    fn set_pin(&self,wire:&[u8])->Result<()>{let p=pinned(&self.base.state.join(NEXT_PROFILE))?;ensure!(p.1==hash(wire),"packed next profile readback changed");*self.pin.borrow_mut()=Some(p);self.current()}
    fn granted(&self)->bool{self.pin.borrow().is_some()&&self.current().is_ok()}
}
impl Authority for NextAuthority{
    fn root(&self,b:&Binding,r:&str,p:&Path)->bool{self.base.root(b,r,p)&&self.current().is_ok()}
    fn local_atomic(&self,p:&Path)->bool{self.base.local_atomic(p)&&self.current().is_ok()}
    fn all_packs(&self,b:&Binding)->bool{self.base.all_packs(b)&&self.current().is_ok()}
    fn fresh_packed_data_catalog(&self,b:&Binding,r:&str,p:&Path)->bool{self.root(b,r,p)}
    fn object(&self,b:&Binding,id:&str,path:&str)->bool{b==&self.base.binding&&self.current().is_ok()&&(self.base.selected.iter().any(|(p,i)|p==path&&i==id)||self.granted()&&self.profile.sources.iter().any(|s|s.path==path&&s.logical_id==id))}
}
struct Owner<'a>{a:&'a NextAuthority,files:RefCell<Vec<BatchSource>>}
impl FreshSourceOwner for Owner<'_>{
    fn current_sources(&self)->Result<Option<Vec<SourceWitness>>>{ensure!(self.a.granted(),"packed next source scope unqualified");let files=self.files.borrow();for f in files.iter(){f.check()?;}let rows=files.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();ensure!(rows==self.a.profile.sources,"packed next source set changed");Ok(Some(rows))}
    fn verify_source_content(&self)->Result<Option<Vec<SourceWitness>>>{if let Some(s)=&self.a.scheduler{s.full()?;}for f in self.files.borrow_mut().iter_mut(){f.bytes()?;}self.current_sources()}
}
impl NextSourceOwner for Owner<'_>{fn current_scope(&self)->Result<Option<NextScope>>{ensure!(self.a.granted(),"packed next scope unqualified");Ok(Some(self.a.profile.scope.clone()))}}
fn put_with_master(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(execute&&digest(prior_catalog)&&digest(prior_baseline),"packed next explicit execute/prior receipts required");
    put_internal(state,Some((leaves,prior_catalog.to_owned(),prior_baseline.to_owned())),execute,m,false,None,None)
}
fn put_internal(state:&Path,manual:Option<(Vec<String>,String,String)>,execute:bool,m:&str,ordinary:bool,expected_wake:Option<&(String,String)>,opened:Option<OpenedPrior>)->Result<serde_json::Value>{
    ensure!(execute,"packed next/scheduler explicit execute required");
    let(public,key,p,base,prior_profile_digest)=match opened{Some(o)=>o,None=>open_prior(state,m)?};base.current()?;ensure!(base.state==security::existing_dir(state)?,"packed pass held owner state differs");absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(replacement_cli::PROFILE))?;
    let(leaves,prior_catalog,prior_baseline,scheduler_pin,scheduler)=match manual{
        Some((l,c,b))=>{absent(&base.state.join(scheduler::WAKE)).context("ordinary wake already queued; no manual append bypass")?;absent(&base.state.join(scheduler::SCHEDULER_PROFILE))?;(l,c,b,None,None)},
        None=>match scheduler::prepare(&base,&public,&key,&prior_profile_digest,ordinary,expected_wake)?{
            scheduler::Prepared::Deferred(out)=>return Ok(out),
            scheduler::Prepared::Ready(r)=>(r.leaves,r.prior_catalog,r.prior_baseline,Some(r.pin),Some(r.fence)),
        }
    };
    let paths=exact_paths(&base.folder,&leaves)?;ensure!(!paths.iter().any(|p|base.selected.iter().any(|(old,_)|old.eq_ignore_ascii_case(p))),"packed next existing selection collision");
    let selected=paths.into_iter().map(|p|Ok((p,fresh_id()?))).collect::<Result<Vec<_>>>()?;let held=open_sources(&base.workspace,&selected)?;
    let binding=cloudsync_formats::repository_key_codec::pack_binding(&public.binding)?;let all_sources=held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();validate_new(&base,&all_sources)?;if let Some(s)=&scheduler{s.reject_aliases(&all_sources)?;}
    // Authenticate prior scope before deriving Data keys or projecting any
    // encoded record. State lock remains held while preparing; no stage writes.
    {let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed next previous attempt retained; inspect/no replay");let(_,ch,bh)=session.prior_for_next()?;ensure!(ch==prior_catalog&&bh==prior_baseline,"packed next prior receipt stale");}
    let codec=DataPackKeySuite::new(m,&public.parameters,&public.binding,p.encrypted)?;let mut held=held;
    let directory=hash(format!("packed-batch-directory/{}/{}",binding,base.folder_id).as_bytes());let parent=hash(format!("packed-batch-parent/{}",binding).as_bytes());let mut records=Vec::new();
    for f in &mut held{let bytes=f.bytes()?;let s=&f.witness;records.push(immutable_pack::prepare_scoped(s.logical_id.clone(),s.digest.clone(),1,1,binding.clone(),directory.clone(),Placement{parent_id:parent.clone(),temperature:1},Domain::Data,p.format,p.encrypted,p.encrypted.then_some(1),&bytes,&codec)?);}
    let builder=PackBuilder::new(base.repository.join("stage"),p.target_bytes)?;let mut complete=Vec::new();let mut pending_indices=BTreeSet::new();
    if scheduler_pin.is_some(){for range in builder.data_directory_ranges(&records)?{if range.len()<2{pending_indices.extend(range);}else{complete.push(range);}}
        if complete.is_empty(){base.current()?;if let Some(s)=&scheduler{s.check()?;}if let Some(pin)=&scheduler_pin{ensure!(pinned(&base.state.join(scheduler::SCHEDULER_PROFILE))?==(pin.file_id.clone(),pin.digest.clone()),"packed scheduler opt-in drift before wait");}return Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_scheduler","status":"waiting_for_complete_group","pending_paths":all_sources.iter().map(|s|&s.path).collect::<Vec<_>>(),"files":0,"stage_files_created":false,"catalog_mutated":false,"automatic_sync":false}));}
    }
    let mut pending_held=Vec::new();let mut committed_held=Vec::new();for(i,file)in held.into_iter().enumerate(){if pending_indices.contains(&i){pending_held.push(file)}else{committed_held.push(file)}}
    let sources=committed_held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();let scheduler_pending=pending_held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();
    let profile=NextProfile{schema:1,prior_profile_digest:prior_profile_digest.clone(),scope:NextScope{repo_id:public.repo_id.clone(),binding_id:binding.clone(),prior_catalog_digest:prior_catalog.to_owned(),prior_baseline_digest:prior_baseline.to_owned(),revision:2,selection_digest:reviewed_selection(2,&sources)?},sources,scheduler_pin,scheduler_pending};
    let mut a=NextAuthority::new(base,profile,&prior_profile_digest)?;a.scheduler=scheduler;let session=FreshPackedCatalog::open(&a.base.repository,public.binding.clone(),&public.repo_id,&a,&key)?;
    ensure!(session.inspect_next()?==FirstStatus::Empty,"packed next previous attempt retained; inspect/no replay");let(_,ch,bh)=session.prior_for_next()?;ensure!(ch==prior_catalog&&bh==prior_baseline,"packed next prior receipt stale before stage");a.current()?;
    let(stages,entries)=if a.profile.scheduler_pin.is_some(){let mut stages=Vec::new();let mut entries=Vec::new();for range in complete{a.current()?;let n=range.len();let(ps,es)=builder.build(Domain::Data,&records[range],GroupMode::Directory,&codec)?;ensure!(ps.len()==1&&es.len()==n&&n>=2,"Data scheduler projection/actual complete group differs");stages.extend(ps);entries.extend(es);}(stages,entries)}else{builder.build(Domain::Data,&records,GroupMode::Directory,&codec)?};
    let mut counts=BTreeMap::<String,usize>::new();for e in &entries{*counts.entry(e.pack_id.clone()).or_default()+=1;}ensure!(entries.len()==a.profile.sources.len()&&counts.len()==stages.len(),"packed next grouping differs");
    if counts.values().any(|n|*n<2){ensure!(session.inspect_next()?==FirstStatus::Empty,"packed next singleton unexpectedly committed");return Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"held_singleton_requires_separate_scope","catalog_mutated":false,"files":0,"automatic_sync":false}));}
    let held=committed_held;
    // Only explicit reviewed revision2 is persisted, never replace old profile.
    let proposal=fresh_id()?;let wire=key.seal(NEXT_PROFILE_DOMAIN,"2",&a.profile)?;if ordinary&&a.current().is_err(){return Ok(serde_json::json!({"schema":1,"status":"held_before_attempt","reason":"owner_or_control_changed","catalog_mutated":false,"stage_files_may_exist":true,"files":0,"ordinary_catalog_activated":false}));}let pinned_result=write_once(&a.base.state.join(NEXT_PROFILE),&wire).and_then(|_|a.set_pin(&wire));if ordinary&&pinned_result.is_err(){return Ok(serde_json::json!({"schema":1,"status":"held_retained_state","files":0,"ordinary_catalog_activated":false}));}pinned_result?;
    let owner=Owner{a:&a,files:RefCell::new(held)};
    #[cfg(test)] let status=session.attach_next(&owner,&codec,&proposal,&stages,entries,true,false);
    #[cfg(not(test))] let status=session.attach_next(&owner,&codec,&proposal,&stages,entries,true);
    let status=match status{Ok(s)=>s,Err(_) if ordinary=>return Ok(serde_json::json!({"schema":1,"status":"held_retained_state","files":0,"ordinary_catalog_activated":false})),Err(e)=>return Err(e)};
    if status!=FirstStatus::VerifiedBaseline{return Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"held_retained_state","files":0,"automatic_sync":false}));}
    let receipt=(||->Result<serde_json::Value>{session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;let mut rows=Vec::new();
    for source in &a.profile.sources{let selected=NextSelectedOwner{session:&session,path:source.path.clone(),id:source.logical_id.clone()};let observed=selected.current_selected()?.context("packed next readback absent")?;rows.push(serde_json::json!({"path":source.path,"logical_id":source.logical_id,"bytes":source.bytes,"logical_digest":source.digest,"pack_id":observed.anchor.pack.id,"pack_manifest_generation":observed.anchor.pack_manifest_generation,"sealed_manifest_digest":observed.anchor.sealed_manifest_digest}));}
    let first=&a.profile.sources[0];let selected=NextSelectedOwner{session:&session,path:first.path.clone(),id:first.logical_id.clone()};let current=selected.current_selected()?.context("packed next current absent")?;
    let mut result=serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"committed_baseline_observed","repository_id":public.repo_id,"prior_catalog_seal_digest":a.profile.scope.prior_catalog_digest,"prior_baseline_seal_digest":a.profile.scope.prior_baseline_digest,"ordinary_catalog_activated":false,"catalog_generation":current.catalog_generation,"catalog_seal_digest":current.catalog_seal_digest,"baseline_seal_digest":current.baseline_seal_digest,"files":rows.len(),"selected":rows,"automatic_sync":false});
    if a.profile.scheduler_pin.is_some(){result["pending_current"]=serde_json::json!(pending_held.iter().all(|f|f.check().is_ok()));result["pending_paths"]=serde_json::json!(a.profile.scheduler_pending.iter().map(|s|&s.path).collect::<Vec<_>>());result["pending_not_committed"]=serde_json::json!(!a.profile.scheduler_pending.is_empty());}
    if ordinary{let terminal=a.current().and_then(|_|a.scheduler.as_ref().context("ordinary fence missing")?.finish(&key,current.catalog_generation,&current.catalog_seal_digest,&current.baseline_seal_digest)).and_then(|_|a.base.current());if terminal.is_err(){return Ok(serde_json::json!({"schema":1,"status":"held_committed_receipt_unknown","historical_commit_observed":true,"files":0,"ordinary_catalog_activated":false}));}result["ordinary_wake_acknowledged"]=serde_json::json!(true);}Ok(result)})();if ordinary&&receipt.is_err(){return Ok(serde_json::json!({"schema":1,"status":"held_committed_receipt_unknown","historical_commit_observed":true,"files":0,"ordinary_catalog_activated":false}));}receipt
}
fn read_with_master(state:&Path,path:&str,output:&Path,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    read_with_master_bound(state,path,output,execute,m,None)
}
fn read_with_master_bound(state:&Path,path:&str,output:&Path,execute:bool,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    ensure!(execute&&valid_batch_path(path),"packed next explicit read requires path/execute");let(public,key,p,base,prior_profile_digest)=open_prior_bound(state,m,family)?;let wire=read_held(&base.state.join(NEXT_PROFILE))?;let profile:NextProfile=key.open(NEXT_PROFILE_DOMAIN,"2",&wire)?;let a=NextAuthority::new(base,profile,&prior_profile_digest)?;a.set_pin(&wire)?;
    let session=FreshPackedCatalog::open(&a.base.repository,public.binding.clone(),&public.repo_id,&a,&key)?;session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;
    let id=a.base.selected.iter().find(|(p,_)|p==path).map(|(_,id)|id.clone()).or_else(||a.profile.sources.iter().find(|s|s.path==path).map(|s|s.logical_id.clone())).context("packed next path outside reviewed scope")?;
    let selected=NextSelectedOwner{session:&session,path:path.to_owned(),id:id.clone()};let output=security::new_path(output)?;ensure!([&a.base.workspace,&a.base.state,&a.base.repository].iter().all(|root|disjoint(root,&output)),"packed next output overlaps profile");let parent=RootLease::open(output.parent().context("packed next output parent")?)?;
    let expected=selected.current_selected()?.context("packed next selected owner absent")?;let codec=DataPackKeySuite::new(m,&public.parameters,&public.binding,p.encrypted)?;let bytes=read_selected_packed_data(&selected,&session.base,&codec,&public.repo_id,&a.profile.scope.binding_id,2,path,&id)?;parent.verify()?;a.current()?;absent(&output)?;
    let mut f=security::open_move_locked(&output,true)?;security::private_file_locked(&f)?;let physical=security::locked_id(&f)?;f.write_all(&bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;let mut got=Vec::new();(&mut f).take(bytes.len() as u64+1).read_to_end(&mut got)?;security::locked_path_matches(&f,&output)?;ensure!(got==bytes&&security::locked_id(&f)?==physical,"packed next output readback uncertain");parent.verify()?;a.current()?;session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;ensure!(selected.current_selected()?.as_ref()==Some(&expected),"packed next owner changed after read; inspect");
    Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_next","status":"verified_readback","repository_id":public.repo_id,"prior_catalog_seal_digest":a.profile.scope.prior_catalog_digest,"prior_baseline_seal_digest":a.profile.scope.prior_baseline_digest,"ordinary_catalog_activated":false,"pack_id":expected.anchor.pack.id,"catalog_generation":expected.catalog_generation,"catalog_seal_digest":expected.catalog_seal_digest,"baseline_seal_digest":expected.baseline_seal_digest,"pack_manifest_generation":expected.anchor.pack_manifest_generation,"sealed_manifest_digest":expected.anchor.sealed_manifest_digest,"path":path,"logical_id":id,"bytes":bytes.len(),"logical_digest":hash(&bytes),"output":output,"output_file_id":physical,"automatic_sync":false}))
}
pub(crate) fn cli_put_next_registered(family:ManagedFamilyLease,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&digest(prior_catalog)&&digest(prior_baseline),"packed next explicit execute/prior required");
    let state=family.existing_layout()?;let m=master()?;let opened=open_prior_bound(&state,&m,Some(Arc::new(family)))?;
    put_internal(&state,Some((leaves,prior_catalog.to_owned(),prior_baseline.to_owned())),execute,&m,false,None,Some(opened))
}
pub(crate) fn cli_read_next_registered(family:ManagedFamilyLease,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{
    family.validate_detached_output(output)?;let state=family.existing_layout()?;let m=master()?;
    read_with_master_bound(&state,path,output,execute,&m,Some(Arc::new(family)))
}
pub(crate) fn cli_configure_scheduler_registered(family:ManagedFamilyLease,leaves:Vec<String>,ch:&str,bh:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;scheduler::configure_with_master_bound(&state,leaves,ch,bh,execute,&m,Some(Arc::new(family)))
}
pub(crate) fn cli_run_scheduler_registered(family:ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;let opened=open_prior_bound(&state,&m,Some(Arc::new(family)))?;
    let mut out=put_internal(&state,None,execute,&m,false,None,Some(opened))?;
    out["automatic_grouping"]=serde_json::json!(true);out["background_service"]=serde_json::json!(false);out["ordinary_catalog_activated"]=serde_json::json!(false);Ok(out)
}
pub(crate) fn cli_queue_ordinary_registered(family:ManagedFamilyLease,changed:Option<&str>,sibling:Option<&str>,ch:Option<&str>,bh:Option<&str>,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;let family=Some(Arc::new(family));
    match(changed,sibling,ch,bh){
        (None,None,None,None)=>scheduler::queue_ordinary_bound(&state,execute,&m,family),
        (Some(c),Some(s),Some(ch),Some(bh))=>replacement_cli::queue_replacement_bound(&state,c,s,ch,bh,execute,&m,family),
        _=>anyhow::bail!("ordinary replacement requires complete explicit reviewed pair and prior seals")
    }
}
pub(crate) fn cli_run_ordinary_registered(family:ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;let opened=open_prior_bound(&state,&m,Some(Arc::new(family)))?;ordinary_with_opened(&state,execute,&m,opened)
}
pub(crate) fn cli_ordinary_status_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;scheduler::idle_status_bound(&state,&m,Some(Arc::new(family)))
}
pub(crate) fn cli_ordinary_control_registered(family:ManagedFamilyLease,action:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;scheduler::idle_control_bound(&state,action,execute,&m,Some(Arc::new(family)))
}
pub(crate) fn cli_enrollment_review_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let m=master()?;enrollment_review_with_master_bound(&state,&m,Some(Arc::new(family)))
}
pub(crate) fn cli_put_next(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(execute,"packed next explicit execute required");let m=master()?;put_with_master(state,leaves,prior_catalog,prior_baseline,execute,&m)}
pub(crate) fn cli_read_next(state:&Path,path:&str,output:&Path,execute:bool)->Result<serde_json::Value>{ensure!(execute,"packed next explicit execute required");let m=master()?;read_with_master(state,path,output,execute,&m)}
pub(crate) fn cli_configure_scheduler(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool)->Result<serde_json::Value>{ensure!(execute,"packed scheduler explicit opt-in required");let m=master()?;scheduler::configure_with_master(state,leaves,prior_catalog,prior_baseline,execute,&m)}
fn run_scheduler_with_master(state:&Path,execute:bool,m:&str)->Result<serde_json::Value>{let mut out=put_internal(state,None,execute,m,false,None,None)?;out["automatic_grouping"]=serde_json::json!(true);out["background_service"]=serde_json::json!(false);out["ordinary_catalog_activated"]=serde_json::json!(false);Ok(out)}
pub(crate) fn cli_run_scheduler(state:&Path,execute:bool)->Result<serde_json::Value>{ensure!(execute,"packed scheduler explicit run required");let m=master()?;run_scheduler_with_master(state,execute,&m)}
#[cfg(test)]
#[test]
fn explicit_folder_next_profile_appends_and_cold_reads_both_generations()->Result<()>{
    let root=tempfile::Builder::new().prefix("packed-next-cli-").tempdir()?.keep().canonicalize()?;let w=root.join("work");let folder=w.join("Docs");let state=root.join("state");let out=root.join("out");let parent=root.join("repo-parent");for p in [&w,&folder,&state,&out,&parent]{security::create_private(p)?;}
    for n in 1u8..=4{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}write_once(&folder.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("repo");let master="synthetic packed next CLI";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into()],8*1024*1024,Format::Gzip,true,true,master)?;ensure!(first["status"]=="committed_baseline_observed","fixture first");
    let ch=first["verified"]["catalog_seal_digest"].as_str().context("first catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("first baseline")?;let next=vec!["3.bin".into(),"4.bin".into()];let sealed=read_held(&state.join(SEALED))?;
    assert!(put_with_master(&state,next.clone(),&hash(b"wrong"),bh,true,master).is_err());assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert!(put_with_master(&state,vec!["1.bin".into(),"3.bin".into()],ch,bh,true,master).is_err());assert!(absent(&state.join(NEXT_PROFILE)).is_ok());
    let result=put_with_master(&state,next.clone(),ch,bh,true,master)?;assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["catalog_generation"],2);assert_eq!(result["files"],2);assert_eq!(read_held(&state.join(SEALED))?,sealed);assert!(put_with_master(&state,next,ch,bh,true,master).is_err());
    for n in [1u8,3]{let path=format!("Docs/{n}.bin");with_current_folder_layout(&state,&path,master,|proof,recheck|{assert!(proof.actual_pack());assert_eq!(proof.pack_members(),2);assert_eq!(proof.catalog_generation(),2);assert_eq!(proof.pack_manifest_generation(),if n==1{1}else{2});assert_eq!(proof.source_digest(),hash(&vec![n;8192]));recheck()})?;let dst=out.join(format!("{n}.bin"));let read=read_with_master(&state,&path,&dst,true,master)?;assert_eq!(read["catalog_generation"],2);assert_eq!(read["pack_manifest_generation"],if n==1{1}else{2});assert_eq!(fs::read(dst)?,vec![n;8192]);}
    assert!(read_batch_with_master(&state,"Docs/1.bin",&out.join("old-first.bin"),true,master).is_err());assert!(read_with_master(&state,"Docs/excluded.bin",&out.join("excluded.bin"),true,master).is_err());assert!(absent(&out.join("excluded.bin")).is_ok());assert_eq!(fs::read(folder.join("excluded.bin"))?,b"excluded");Ok(())
}

/// Actual current folder-batch layout. A retained second-generation attempt
/// never renders a first-generation current badge; cold history remains readable
/// only through its existing explicitly scoped read routes.
#[doc(hidden)] pub fn with_current_folder_layout<T>(state:&Path,path:&str,m:&str,use_proof:impl FnOnce(&layout::CurrentPackedLayoutProof<'_>,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
    ensure!(valid_batch_path(path),"packed folder layout path invalid");let(public,key,p,base,prior_digest)=open_prior(state,m)?;
    match fs::symlink_metadata(base.state.join(NEXT_PROFILE)){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
            let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed folder layout successor unresolved");
            let(cat,ch)=session.read_catalog()?;let(ack,_)=session.baseline(&cat,&ch)?;let id=base.selected.iter().find(|(p,_)|p==path).context("packed folder layout path not selected")?.1.clone();let source=ack.sources.iter().find(|s|s.path==path&&s.logical_id==id).context("packed folder layout source absent")?;
            let selected=SelectedOwner{session:&session,path:path.to_owned(),id};let anchors=cat.anchors.into_values().collect::<Vec<_>>();let codec=DataPackKeySuite::new(m,&public.parameters,&public.binding,p.encrypted)?;layout::with_proof(&session,&selected,&codec,&base.workspace,&p.workspace_id,&prior_digest,source,&anchors,use_proof)
        },
        Ok(_)=>{
            let wire=read_held(&base.state.join(NEXT_PROFILE))?;let profile:NextProfile=key.open(NEXT_PROFILE_DOMAIN,"2",&wire)?;let a=NextAuthority::new(base,profile,&prior_digest)?;a.set_pin(&wire)?;
            let session=FreshPackedCatalog::open(&a.base.repository,public.binding.clone(),&public.repo_id,&a,&key)?;session.verify_next_scope(&a.profile.scope,&a.profile.sources)?;
            let(prior,ch,_)=session.prior_for_next()?;let(old_ack,_)=session.baseline(&prior,&ch)?;
            let source=old_ack.sources.iter().chain(a.profile.sources.iter()).find(|s|s.path==path).context("packed folder layout path not selected")?;
            let selected=NextSelectedOwner{session:&session,path:path.to_owned(),id:source.logical_id.clone()};let anchors=session.current_layout_anchors(&a.profile.scope,&a.profile.sources)?;
            let codec=DataPackKeySuite::new(m,&public.parameters,&public.binding,p.encrypted)?;layout::with_proof(&session,&selected,&codec,&a.base.workspace,&p.workspace_id,&hash(&wire),source,&anchors,use_proof)
        },
        Err(e)=>Err(e.into()),
    }
}


#[cfg(test)]
#[test]
fn explicit_marker2_scheduler_groups_only_approved_new_leaves_and_holds_modified_old()->Result<()>{
    let root=tempfile::Builder::new().prefix("packed-auto-").tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let out=root.join("o");let parent=root.join("p");for p in [&w,&folder,&state,&out,&parent]{security::create_private(p)?;}
    let old=vec![1u8;8192];write_once(&folder.join("old.bin"),&old)?;write_once(&folder.join("peer.bin"),&vec![2u8;8192])?;write_once(&folder.join("new1.bin"),&vec![3u8;8192])?;write_once(&folder.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("r");let master="synthetic packed auto scheduler";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["old.bin".into(),"peer.bin".into()],8*1024*1024,Format::Gzip,true,true,master)?;ensure!(first["status"]=="committed_baseline_observed","scheduler fixture first");
    let ch=first["verified"]["catalog_seal_digest"].as_str().context("first catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("first baseline")?;let approved=vec!["new1.bin".into(),"new2.bin".into()];
    assert!(run_scheduler_with_master(&state,true,master).is_err());assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert!(scheduler::configure_with_master(&state,approved.clone(),ch,bh,false,master).is_err());assert!(absent(&state.join(scheduler::SCHEDULER_PROFILE)).is_ok());
    assert!(scheduler::configure_with_master(&state,vec!["old.bin".into(),"new1.bin".into()],ch,bh,true,master).is_err());let configured=scheduler::configure_with_master(&state,approved.clone(),ch,bh,true,master)?;assert_eq!(configured["status"],"configured_not_run");
    let waiting=run_scheduler_with_master(&state,true,master)?;assert_eq!(waiting["status"],"waiting_for_pair");assert_eq!(waiting["eligible"],1);assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert_eq!(repository::latest(&repo.join("pack-generations"))?,1);
    write_once(&folder.join("new2.bin"),&vec![4u8;8192])?;let physical=security::identity(&folder.join("old.bin"),false)?;let mut changed=fs::OpenOptions::new().write(true).open(folder.join("old.bin"))?;changed.write_all(&[7])?;changed.sync_all()?;drop(changed);assert_eq!(security::identity(&folder.join("old.bin"),false)?,physical);
    let held=run_scheduler_with_master(&state,true,master)?;assert_eq!(held["status"],"held_existing_source_changed");assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert_eq!(repository::latest(&repo.join("catalog-generations"))?,1);
    let mut restored=fs::OpenOptions::new().write(true).open(folder.join("old.bin"))?;restored.write_all(&old)?;restored.sync_all()?;drop(restored);
    assert!(put_with_master(&state,approved,ch,bh,true,master).is_err());let result=run_scheduler_with_master(&state,true,master)?;assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["automatic_grouping"],true);assert_eq!(result["background_service"],false);assert_eq!(result["files"],2);assert_eq!(result["catalog_generation"],2);
    let rows=result["selected"].as_array().context("scheduler selected rows")?;assert_eq!(rows[0]["path"],"Docs/new1.bin");assert_eq!(rows[1]["path"],"Docs/new2.bin");assert!(run_scheduler_with_master(&state,true,master).is_err());
    let read=read_with_master(&state,"Docs/new2.bin",&out.join("new2.bin"),true,master)?;assert_eq!(read["status"],"verified_readback");assert_eq!(fs::read(out.join("new2.bin"))?,vec![4u8;8192]);assert_eq!(fs::read(folder.join("excluded.bin"))?,b"excluded");assert!(read_with_master(&state,"Docs/excluded.bin",&out.join("excluded.bin"),true,master).is_err());Ok(())
}


#[cfg(test)]
#[test]
fn explicit_scheduler_complete_pairs_commit_only_and_singletons_never_create_stage_or_badge()->Result<()>{
    let root=tempfile::Builder::new().prefix("packed-auto-pair-").tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let out=root.join("o");let parent=root.join("p");for p in [&w,&folder,&state,&out,&parent]{security::create_private(p)?;}
    write_once(&folder.join("a.bin"),b"prior a")?;write_once(&folder.join("b.bin"),b"prior b")?;for(name,byte)in [("new1.bin",3u8),("new2.bin",4u8)]{let path=folder.join(name);absent(&path)?;let expected=vec![byte;5*1024*1024];let mut f=security::open_move_locked(&path,true)?;security::private_file_locked(&f)?;let id=security::locked_id(&f)?;f.write_all(&expected)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;let mut got=Vec::new();(&mut f).take(expected.len() as u64+1).read_to_end(&mut got)?;security::locked_path_matches(&f,&path)?;ensure!(got==expected&&security::locked_id(&f)?==id,"fixture large source readback differs");}write_once(&folder.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("r");let master="synthetic complete pack scheduler";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["a.bin".into(),"b.bin".into()],8*1024*1024,Format::Raw,false,true,master)?;ensure!(first["status"]=="committed_baseline_observed","fixture prior");
    let ch=first["verified"]["catalog_seal_digest"].as_str().context("first catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("first baseline")?;scheduler::configure_with_master(&state,vec!["new1.bin".into(),"new2.bin".into(),"new3.bin".into()],ch,bh,true,master)?;
    let stage_names=||->Result<Vec<std::ffi::OsString>>{let mut rows=fs::read_dir(repo.join("stage"))?.map(|e|Ok(e?.file_name())).collect::<Result<Vec<_>>>()?;rows.sort();Ok(rows)};let before=stage_names()?;
    for _ in 0..2{let waiting=run_scheduler_with_master(&state,true,master)?;assert_eq!(waiting["status"],"waiting_for_complete_group");assert_eq!(waiting["stage_files_created"],false);assert_eq!(stage_names()?,before);assert!(absent(&state.join(NEXT_PROFILE)).is_ok());assert_eq!(repository::latest(&repo.join("pack-generations"))?,1);}
    for(n,byte)in [("new1.bin",3u8),("new2.bin",4u8)]{let mut f=fs::OpenOptions::new().write(true).truncate(true).open(folder.join(n))?;f.write_all(&vec![byte;3*1024*1024])?;f.sync_all()?;}write_once(&folder.join("new3.bin"),&vec![5u8;3*1024*1024])?;
    let result=run_scheduler_with_master(&state,true,master)?;assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["files"],2);assert_eq!(result["pending_paths"],serde_json::json!(["Docs/new3.bin"]));assert_eq!(result["pending_not_committed"],true);assert_eq!(result["pending_current"],true);assert_eq!(result["selected"][0]["pack_id"],result["selected"][1]["pack_id"]);
    let after=stage_names()?;assert_eq!(after,before,"publishing moves the stage and leaves no second copy");assert_eq!(repository::latest(&repo.join("pack-generations"))?,2);assert!(run_scheduler_with_master(&state,true,master).is_err());assert_eq!(stage_names()?,after);
    assert!(read_with_master(&state,"Docs/new3.bin",&out.join("new3.bin"),true,master).is_err());assert!(with_current_folder_layout(&state,"Docs/new3.bin",master,|_,_|Ok(())).is_err());assert!(absent(&out.join("new3.bin")).is_ok());assert_eq!(fs::read(folder.join("new3.bin"))?,vec![5u8;3*1024*1024]);assert_eq!(fs::read(folder.join("excluded.bin"))?,b"excluded");
    let read=read_with_master(&state,"Docs/new2.bin",&out.join("new2.bin"),true,master)?;assert_eq!(read["status"],"verified_readback");assert_eq!(fs::read(out.join("new2.bin"))?,vec![4u8;3*1024*1024]);Ok(())
}
fn ordinary_with_master(state:&Path,execute:bool,m:&str)->Result<serde_json::Value>{ensure!(execute,"marker2 ordinary explicit execute required");ordinary_with_opened(state,execute,m,open_prior(state,m)?)}
fn ordinary_with_opened(state:&Path,execute:bool,m:&str,opened:OpenedPrior)->Result<serde_json::Value>{ensure!(execute,"marker2 ordinary explicit execute required");let mut out=match scheduler::queued_route(&opened.3,&opened.1)?{None=>serde_json::json!({"schema":1,"status":"waiting_for_durable_wake","files":0,"catalog_mutated":false}),Some((scheduler::WakeRoute::Append,pin))=>put_internal(state,None,execute,m,true,Some(&pin),Some(opened))?,Some((scheduler::WakeRoute::Replacement{changed,sibling,prior_catalog,prior_baseline},pin))=>replacement_cli::run_ordinary_replacement_pinned(state,&changed,&sibling,&prior_catalog,&prior_baseline,execute,m,Some(&pin),Some(opened))?};out["marker2_ordinary_pass"]=serde_json::json!(true);out["background_service"]=serde_json::json!(false);out["ordinary_catalog_activated"]=serde_json::json!(false);Ok(out)}
fn queue_ordinary_with_master(state:&Path,changed:Option<&str>,sibling:Option<&str>,ch:Option<&str>,bh:Option<&str>,execute:bool,m:&str)->Result<serde_json::Value>{match(changed,sibling,ch,bh){(None,None,None,None)=>scheduler::queue_ordinary(state,execute,m),(Some(c),Some(s),Some(ch),Some(bh))=>replacement_cli::queue_replacement(state,c,s,ch,bh,execute,m),_=>anyhow::bail!("ordinary replacement requires complete explicit reviewed pair and prior seals")}}
pub(crate) fn cli_queue_ordinary(state:&Path,changed:Option<&str>,sibling:Option<&str>,ch:Option<&str>,bh:Option<&str>,execute:bool)->Result<serde_json::Value>{ensure!(execute,"marker2 ordinary wake execute required");let m=master()?;queue_ordinary_with_master(state,changed,sibling,ch,bh,execute,&m)}
pub(crate) fn cli_run_ordinary(state:&Path,execute:bool)->Result<serde_json::Value>{ensure!(execute,"marker2 ordinary pass execute required");let m=master()?;ordinary_with_master(state,execute,&m)}
#[cfg(test)]
#[test]
fn marker2_ordinary_wake_pause_stop_then_real_selected_append()->Result<()>{
    let root=tempfile::tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let parent=root.join("p");for p in [&w,&folder,&state,&parent]{security::create_private(p)?;}
    for n in 1u8..=4{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}write_once(&folder.join("excluded.bin"),b"excluded")?;
    let repo=parent.join("r");let m="synthetic marker2 ordinary wake";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into()],8*1024*1024,Format::Raw,false,true,m)?;
    let ch=first["verified"]["catalog_seal_digest"].as_str().context("catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("baseline")?;
    scheduler::configure_with_master(&state,vec!["3.bin".into(),"4.bin".into()],ch,bh,true,m)?;
    assert_eq!(ordinary_with_master(&state,true,m)?["status"],"waiting_for_durable_wake");assert!(queue_ordinary_with_master(&state,Some("1.bin"),None,None,None,true,m).is_err());queue_ordinary_with_master(&state,None,None,None,None,true,m)?;
    let wake=read_held(&state.join("sync.request"))?;assert!(run_scheduler_with_master(&state,true,m).is_err());
    for flag in ["pause.request","stop.request"]{write_once(&state.join(flag),b"hold")?;assert_eq!(ordinary_with_master(&state,true,m)?["status"],"held_paused_or_stopped");assert_eq!(read_held(&state.join("sync.request"))?,wake);assert!(absent(&state.join(NEXT_PROFILE)).is_ok());fs::remove_file(state.join(flag))?;}
    let done=ordinary_with_master(&state,true,m)?;assert_eq!(done["status"],"committed_baseline_observed");assert_eq!(done["ordinary_wake_acknowledged"],true);assert_eq!(done["files"],2);assert_eq!(read_held(&state.join("sync.request"))?,wake);assert!(state.join("packed-ordinary-wake-ack").is_file());assert!(ordinary_with_master(&state,true,m).is_err());assert_eq!(fs::read(folder.join("excluded.bin"))?,b"excluded");Ok(())
}
#[cfg(test)]
#[test]
fn marker2_ordinary_dispatch_moves_exact_held_owner_without_reopen()->Result<()>{
    let root=tempfile::tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let parent=root.join("p");for p in [&w,&folder,&state,&parent]{security::create_private(p)?;}
    for n in 1u8..=4{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}let repo=parent.join("r");let m="synthetic held owner dispatch";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into()],8*1024*1024,Format::Raw,false,true,m)?;let ch=first["verified"]["catalog_seal_digest"].as_str().context("catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("baseline")?;scheduler::configure_with_master(&state,vec!["3.bin".into(),"4.bin".into()],ch,bh,true,m)?;queue_ordinary_with_master(&state,None,None,None,None,true,m)?;
    let opened=open_prior(&state,m)?;assert!(state_lock(&state,false).is_err());let pin=pinned(&state.join(scheduler::WAKE))?;assert_eq!(scheduler::queued_route(&opened.3,&opened.1)?.context("queued route")?.1,pin);
    let result=ordinary_with_opened(&state,true,m,opened)?;assert_eq!(result["status"],"committed_baseline_observed");assert_eq!(result["ordinary_wake_acknowledged"],true);assert_eq!(result["files"],2);assert_eq!(pinned(&state.join(scheduler::WAKE))?,pin);assert!(state_lock(&state,false).is_ok());assert!(ordinary_with_master(&state,true,m).is_err());Ok(())
}
pub(crate) fn cli_ordinary_status(state:&Path)->Result<serde_json::Value>{let m=master()?;scheduler::idle_status(state,&m)}
pub(crate) fn cli_ordinary_control(state:&Path,action:&str,execute:bool)->Result<serde_json::Value>{ensure!(execute,"marker2 control requires execute");let m=master()?;scheduler::idle_control(state,action,execute,&m)}
#[cfg(test)]
#[test]
fn marker2_idle_authenticated_control_retains_wake_and_sticky_stop()->Result<()>{
    let root=tempfile::tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let parent=root.join("p");for p in [&w,&folder,&state,&parent]{security::create_private(p)?;}
    for n in 1u8..=4{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}let repo=parent.join("r");let m="synthetic marker2 idle controls";let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into()],8*1024*1024,Format::Raw,false,true,m)?;let ch=first["verified"]["catalog_seal_digest"].as_str().context("catalog")?;let bh=first["verified"]["baseline_seal_digest"].as_str().context("baseline")?;scheduler::configure_with_master(&state,vec!["3.bin".into(),"4.bin".into()],ch,bh,true,m)?;
    assert_eq!(scheduler::idle_status(&state,m)?["status"],"no_wake");assert!(scheduler::idle_control(&state,"pause",true,m).is_err());queue_ordinary_with_master(&state,None,None,None,None,true,m)?;
    let wake=pinned(&state.join(scheduler::WAKE))?;assert_eq!(scheduler::idle_control(&state,"pause",true,m)?["status"],"paused");assert_eq!(scheduler::idle_status(&state,m)?["status"],"paused");assert_eq!(ordinary_with_master(&state,true,m)?["status"],"held_paused_or_stopped");
    let original_wake=state.join(scheduler::WAKE);let parked=state.join("fixture-exact-original-wake");let bytes=read_held(&original_wake)?;fs::rename(&original_wake,&parked)?;write_once(&original_wake,&bytes)?;assert_ne!(pinned(&original_wake)?.0,wake.0);assert_eq!(scheduler::idle_status(&state,m)?["status"],"held_unqualified_control");assert!(scheduler::idle_control(&state,"resume",true,m).is_err());fs::remove_file(&original_wake)?;fs::rename(&parked,&original_wake)?;assert_eq!(pinned(&original_wake)?,wake);
    assert_eq!(scheduler::idle_control(&state,"resume",true,m)?["status"],"wake_queued");assert!(absent(&state.join("pause.request")).is_ok());assert_eq!(pinned(&state.join(scheduler::WAKE))?,wake);
    write_once(&state.join("pause.request"),b"unqualified legacy marker")?;assert_eq!(scheduler::idle_status(&state,m)?["status"],"held_unqualified_control");assert!(scheduler::idle_control(&state,"resume",true,m).is_err());assert_eq!(read_held(&state.join("pause.request"))?,b"unqualified legacy marker");fs::remove_file(state.join("pause.request"))?;
    assert_eq!(scheduler::idle_control(&state,"stop",true,m)?["status"],"stopped");assert!(scheduler::idle_control(&state,"resume",true,m).is_err());assert_eq!(scheduler::idle_status(&state,m)?["status"],"stopped");assert_eq!(ordinary_with_master(&state,true,m)?["status"],"held_paused_or_stopped");assert_eq!(pinned(&state.join(scheduler::WAKE))?,wake);assert_eq!(repository::latest(&repo.join("catalog-generations"))?,1);Ok(())
}
pub(crate) fn enrollment_review_with_master(state:&Path,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    enrollment_review_with_master_bound(state,m,None)
}
pub(crate) fn enrollment_review_with_master_bound(state:&Path,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    let(public,key,p,base,prior_digest)=open_prior_bound(state,m,family)?;absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(replacement_cli::PROFILE))?;
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;
    ensure!(session.inspect_next()?==FirstStatus::Empty,"marker2 enrollment requires exact current first committed baseline");
    let(cat,ch,bh)=session.prior_for_next()?;let(ack,_) = session.baseline(&cat,&ch)?;
    ensure!(ack.sources.len()==p.selected.len()&&ack.sources.iter().all(|s|p.selected.iter().any(|(path,id)|path==&s.path&&id==&s.logical_id)),"marker2 enrollment selection differs");
    let selection_digest=reviewed_selection(1,&ack.sources)?;let pin=base.pin.borrow();let pin=pin.as_ref().context("marker2 profile not held")?;
    ensure!(pin.profile_hash==prior_digest,"marker2 enrollment profile drift");base.current()?;
    Ok(serde_json::json!({"schema":1,"mode":"marker2_enrollment_review","repository_id":public.repo_id,"binding_id":cloudsync_formats::repository_key_codec::pack_binding(&public.binding)?,"workspace":p.workspace,"state":p.state,"repository":p.repository,"workspace_file_id":p.workspace_id,"state_file_id":p.state_id,"repository_file_id":p.repository_id,"state_lock_file_id":p.state_lock_id,"public_file_id":pin.public_id,"public_digest":pin.public_hash,"profile_file_id":pin.profile_id,"profile_digest":pin.profile_hash,"selected_revision":1,"selection_digest":selection_digest,"catalog_seal_digest":ch,"baseline_seal_digest":bh,"ordinary_v1_activated":false,"credential_returned":false,"enrollment_written":false}))
}
pub(crate) fn cli_enrollment_review(state:&Path)->Result<serde_json::Value>{let m=master()?;enrollment_review_with_master(state,&m)}
#[cfg(test)]
#[test]
fn marker2_enrollment_review_exact_held_profile_and_no_credential_or_writes()->Result<()>{
    let root=tempfile::tempdir()?.keep().canonicalize()?;let w=root.join("w");let folder=w.join("Docs");let state=root.join("s");let parent=root.join("p");for p in [&w,&folder,&state,&parent]{security::create_private(p)?;}
    for n in 1u8..=2{write_once(&folder.join(format!("{n}.bin")),&vec![n;8192])?;}let repo=parent.join("r");let m="synthetic marker2 enrollment";
    let first=put_batch_with_master(&state,&w,&repo,"Docs".into(),vec!["1.bin".into(),"2.bin".into()],8*1024*1024,Format::Raw,false,true,m)?;
    let before=read_held(&state.join(SEALED))?;let review=enrollment_review_with_master(&state,m)?;assert_eq!(review["mode"],"marker2_enrollment_review");assert_eq!(review["selected_revision"],1);assert_eq!(review["catalog_seal_digest"],first["verified"]["catalog_seal_digest"]);assert_eq!(review["baseline_seal_digest"],first["verified"]["baseline_seal_digest"]);assert_eq!(review["profile_digest"],hash(&before));assert_eq!(review["workspace_file_id"],security::identity(&w,true)?);assert_eq!(review["state_file_id"],security::identity(&state,true)?);assert_eq!(review["repository_file_id"],security::identity(&repo,true)?);assert_eq!(review["credential_returned"],false);assert_eq!(review["enrollment_written"],false);assert!(!review.to_string().contains(m));assert!(enrollment_review_with_master(&state,"wrong synthetic master").is_err());assert_eq!(read_held(&state.join(SEALED))?,before);assert!(absent(&state.join(scheduler::WAKE)).is_ok());Ok(())
}
