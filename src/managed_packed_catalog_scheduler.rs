//! Explicit opt-in bounded same-folder scheduler pass for an existing brand-new
//! marker2 folder-batch. It discovers only user-approved leaf names, never an
//! ordinary workspace. This first successor is insert-only: modified/missing
//! old selected items are detected and HOLD the pass; replacement needs its
//! own reviewed transaction. No timer, auto-retry, GC or raw fallback.
use super::*;
pub(super) const SCHEDULER_PROFILE:&str="packed-auto-scheduler-sealed";
const DOMAIN:&str="packed-data-explicit-auto-scheduler-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
pub(super) struct SchedulerPin{pub(super) file_id:String,pub(super) digest:String}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct SchedulerProfile{schema:u32,enabled:bool,repo_id:String,binding_id:String,prior_profile_digest:String,prior_catalog:String,prior_baseline:String,approved_leaves:Vec<String>}
fn validate(base:&BatchAuthority,p:&SchedulerProfile,prior_digest:&str)->Result<()>{
    ensure!(p.schema==1&&p.enabled&&p.repo_id==base.repo&&p.binding_id==crate::repository_key_codec::pack_binding(&base.binding)?&&p.prior_profile_digest==prior_digest&&digest(&p.prior_catalog)&&digest(&p.prior_baseline),"packed scheduler scope differs");
    let paths=exact_paths(&base.folder,&p.approved_leaves)?;ensure!(!paths.iter().any(|path|base.selected.iter().any(|(old,_)|old.eq_ignore_ascii_case(path))),"packed scheduler approved leaf overlaps an existing selected item");Ok(())
}
pub(super) struct SchedulerFence{old:RefCell<Vec<BatchSource>>}
impl SchedulerFence{
    pub(super) fn check(&self)->Result<()>{for f in self.old.borrow().iter(){f.check()?;}Ok(())}
    pub(super) fn full(&self)->Result<()>{for f in self.old.borrow_mut().iter_mut(){f.bytes()?;}Ok(())}
}
pub(super) struct Ready{pub(super) leaves:Vec<String>,pub(super) prior_catalog:String,pub(super) prior_baseline:String,pub(super) pin:SchedulerPin,pub(super) fence:SchedulerFence}
pub(super) enum Prepared{Ready(Ready),Deferred(serde_json::Value)}
fn deferred(status:&str,eligible:usize)->Prepared{Prepared::Deferred(serde_json::json!({"schema":1,"mode":"managed_packed_data_scheduler","status":status,"eligible":eligible,"files":0,"catalog_mutated":false,"automatic_grouping":true,"background_service":false,"ordinary_catalog_activated":false}))}
pub(super) fn prepare(base:&BatchAuthority,public:&Public,key:&CatalogKey,prior_profile_digest:&str)->Result<Prepared>{
    let file=base.state.join(SCHEDULER_PROFILE);let wire=read_held(&file)?;let p:SchedulerProfile=key.open(DOMAIN,"1",&wire)?;validate(base,&p,prior_profile_digest)?;
    let(file_id,observed)=pinned(&file)?;ensure!(observed==hash(&wire),"packed scheduler profile changed");let pin=SchedulerPin{file_id,digest:observed};
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,base,key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed scheduler existing attempt/current head; no replay");
    let(prior,ch,bh)=session.prior_for_next()?;ensure!(p.prior_catalog==ch&&p.prior_baseline==bh,"packed scheduler prior receipt stale");let(ack,_)=session.baseline(&prior,&ch)?;
    // Existing selected items must still be the same resident originals, with
    // exact baseline FileID and bytes. Never auto-replace or ignore a conflict.
    let held=match open_sources(&base.workspace,&base.selected){Ok(h)=>h,Err(_)=>return Ok(deferred("held_existing_source_changed",0))};
    let rows=held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();if rows!=ack.sources{return Ok(deferred("held_existing_source_changed",0));}
    let mut leaves=Vec::new();for leaf in &p.approved_leaves{let path=base.workspace.join(&base.folder).join(leaf);match fs::symlink_metadata(&path){Ok(meta)=>{ensure!(resident(&meta)&&meta.len()<=immutable_pack::MAX_RECORD as u64,"packed scheduler selected new leaf not resident/in bound");leaves.push(leaf.clone());},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}}
    if leaves.len()<2{return Ok(deferred("waiting_for_pair",leaves.len()));}
    ensure!(pinned(&file)?==(pin.file_id.clone(),pin.digest.clone()),"packed scheduler profile drift");Ok(Prepared::Ready(Ready{leaves,prior_catalog:ch,prior_baseline:bh,pin,fence:SchedulerFence{old:RefCell::new(held)}}))
}
pub(super) fn configure_with_master(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(execute&&digest(prior_catalog)&&digest(prior_baseline),"packed scheduler explicit execute/prior receipts required");let(public,key,_,base,prior_digest)=open_prior(state,m)?;absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(super::replacement_cli::PROFILE))?;absent(&base.state.join(SCHEDULER_PROFILE))?;
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed scheduler requires pristine first committed generation");let(_,ch,bh)=session.prior_for_next()?;ensure!(ch==prior_catalog&&bh==prior_baseline,"packed scheduler prior receipt stale");
    let p=SchedulerProfile{schema:1,enabled:true,repo_id:public.repo_id.clone(),binding_id:crate::repository_key_codec::pack_binding(&public.binding)?,prior_profile_digest:prior_digest.clone(),prior_catalog:ch,prior_baseline:bh,approved_leaves:leaves};validate(&base,&p,&prior_digest)?;
    let wire=key.seal(DOMAIN,"1",&p)?;write_once(&base.state.join(SCHEDULER_PROFILE),&wire)?;let actual=read_held(&base.state.join(SCHEDULER_PROFILE))?;ensure!(actual==wire&&key.open::<SchedulerProfile>(DOMAIN,"1",&actual)?==p&&session.inspect_next()?==FirstStatus::Empty,"packed scheduler opt-in readback changed");base.current()?;
    Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_scheduler","status":"configured_not_run","approved_leaves":p.approved_leaves,"catalog_mutated":false,"automatic_grouping":true,"background_service":false,"ordinary_catalog_activated":false}))
}