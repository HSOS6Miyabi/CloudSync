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
    ensure!(p.schema==1&&p.enabled&&p.repo_id==base.repo&&p.binding_id==cloudsync_formats::repository_key_codec::pack_binding(&base.binding)?&&p.prior_profile_digest==prior_digest&&digest(&p.prior_catalog)&&digest(&p.prior_baseline),"packed scheduler scope differs");
    let paths=exact_paths(&base.folder,&p.approved_leaves)?;ensure!(!paths.iter().any(|path|base.selected.iter().any(|(old,_)|old.eq_ignore_ascii_case(path))),"packed scheduler approved leaf overlaps an existing selected item");Ok(())
}
pub(super) struct SchedulerFence{old:RefCell<Vec<BatchSource>>,ordinary:Option<OrdinaryWake>}
impl SchedulerFence{
    pub(super) fn check(&self)->Result<()>{if let Some(w)=&self.ordinary{w.check()?;}for f in self.old.borrow().iter(){f.check()?;}Ok(())}
    pub(super) fn reject_aliases(&self,new:&[SourceWitness])->Result<()>{let old=self.old.borrow();ensure!(new.iter().all(|n|old.iter().all(|o|n.physical_id!=o.witness.physical_id)),"approved new leaf aliases authenticated old source");Ok(())}
    pub(super) fn full(&self)->Result<()>{self.check()?;for f in self.old.borrow_mut().iter_mut(){f.bytes()?;}self.check()}
    pub(super) fn finish(&self,key:&CatalogKey,generation:u64,catalog:&str,baseline:&str)->Result<()>{if let Some(w)=&self.ordinary{w.finish(key,generation,catalog,baseline)?;}Ok(())}
}
pub(super) struct Ready{pub(super) leaves:Vec<String>,pub(super) prior_catalog:String,pub(super) prior_baseline:String,pub(super) pin:SchedulerPin,pub(super) fence:SchedulerFence}
pub(super) enum Prepared{Ready(Ready),Deferred(serde_json::Value)}
fn deferred(status:&str,eligible:usize)->Prepared{Prepared::Deferred(serde_json::json!({"schema":1,"mode":"managed_packed_data_scheduler","status":status,"eligible":eligible,"files":0,"catalog_mutated":false,"automatic_grouping":true,"background_service":false,"ordinary_catalog_activated":false}))}
#[doc(hidden)] pub fn prepare(base:&BatchAuthority,public:&Public,key:&CatalogKey,prior_profile_digest:&str,ordinary:bool,expected_wake:Option<&(String,String)>)->Result<Prepared>{
    let file=base.state.join(SCHEDULER_PROFILE);let wire=read_held(&file)?;let p:SchedulerProfile=key.open(DOMAIN,"1",&wire)?;validate(base,&p,prior_profile_digest)?;
    let(file_id,observed)=pinned(&file)?;ensure!(observed==hash(&wire),"packed scheduler profile changed");let pin=SchedulerPin{file_id,digest:observed};
    if !ordinary{absent(&base.state.join(WAKE)).context("marker2 ordinary wake exists; use admitted ordinary pass")?;}
    let ordinary=if ordinary{match OrdinaryWake::open(base,key,&pin)?{Some(w)=>{w.require_pin(expected_wake)?;Some(w)},None=>{ensure!(expected_wake.is_none(),"queued wake vanished");return Ok(deferred("waiting_for_durable_wake",0))}}}else{None};if let Some(w)=&ordinary{if w.check().is_err(){return Ok(deferred("held_paused_or_stopped",0));}}
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,base,key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed scheduler existing attempt/current head; no replay");
    let(prior,ch,bh)=session.prior_for_next()?;ensure!(p.prior_catalog==ch&&p.prior_baseline==bh,"packed scheduler prior receipt stale");let(ack,_)=session.baseline(&prior,&ch)?;
    // Existing selected items must still be the same resident originals, with
    // exact baseline FileID and bytes. Never auto-replace or ignore a conflict.
    let held=match open_sources(&base.workspace,&base.selected){Ok(h)=>h,Err(_)=>return Ok(deferred("held_existing_source_changed",0))};
    let rows=held.iter().map(|f|f.witness.clone()).collect::<Vec<_>>();if rows!=ack.sources{return Ok(deferred("held_existing_source_changed",0));}
    let mut leaves=Vec::new();for leaf in &p.approved_leaves{let path=base.workspace.join(&base.folder).join(leaf);match fs::symlink_metadata(&path){Ok(meta)=>{ensure!(resident(&meta)&&meta.len()<=immutable_pack::MAX_RECORD as u64,"packed scheduler selected new leaf not resident/in bound");leaves.push(leaf.clone());},Err(e)if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}}
    if leaves.len()<2{return Ok(deferred("waiting_for_pair",leaves.len()));}
    ensure!(pinned(&file)?==(pin.file_id.clone(),pin.digest.clone()),"packed scheduler profile drift");Ok(Prepared::Ready(Ready{leaves,prior_catalog:ch,prior_baseline:bh,pin,fence:SchedulerFence{old:RefCell::new(held),ordinary}}))
}
pub(super) fn configure_with_master(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    configure_with_master_bound(state,leaves,prior_catalog,prior_baseline,execute,m,None)
}
pub(super) fn configure_with_master_bound(state:&Path,leaves:Vec<String>,prior_catalog:&str,prior_baseline:&str,execute:bool,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    ensure!(execute&&digest(prior_catalog)&&digest(prior_baseline),"packed scheduler explicit execute/prior receipts required");let(public,key,_,base,prior_digest)=open_prior_bound(state,m,family)?;absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(super::replacement_cli::PROFILE))?;absent(&base.state.join(SCHEDULER_PROFILE))?;absent(&base.state.join(WAKE)).context("ordinary wake already queued; no scheduler supersession")?;
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;ensure!(session.inspect_next()?==FirstStatus::Empty,"packed scheduler requires pristine first committed generation");let(_,ch,bh)=session.prior_for_next()?;ensure!(ch==prior_catalog&&bh==prior_baseline,"packed scheduler prior receipt stale");
    let p=SchedulerProfile{schema:1,enabled:true,repo_id:public.repo_id.clone(),binding_id:cloudsync_formats::repository_key_codec::pack_binding(&public.binding)?,prior_profile_digest:prior_digest.clone(),prior_catalog:ch,prior_baseline:bh,approved_leaves:leaves};validate(&base,&p,&prior_digest)?;
    let wire=key.seal(DOMAIN,"1",&p)?;write_once(&base.state.join(SCHEDULER_PROFILE),&wire)?;let actual=read_held(&base.state.join(SCHEDULER_PROFILE))?;ensure!(actual==wire&&key.open::<SchedulerProfile>(DOMAIN,"1",&actual)?==p&&session.inspect_next()?==FirstStatus::Empty,"packed scheduler opt-in readback changed");base.current()?;
    Ok(serde_json::json!({"schema":1,"mode":"managed_packed_data_scheduler","status":"configured_not_run","approved_leaves":p.approved_leaves,"catalog_mutated":false,"automatic_grouping":true,"background_service":false,"ordinary_catalog_activated":false}))
}
pub(super) const WAKE:&str="sync.request";
const ACK:&str="packed-ordinary-wake-ack";
const WAKE_DOMAIN:&str="packed-marker2-ordinary-wake-v1";
const ACK_DOMAIN:&str="packed-marker2-ordinary-ack-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
pub(super) enum WakeRoute{Append,Replacement{changed:String,sibling:String,prior_catalog:String,prior_baseline:String}}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct Wake{schema:u32,profile_digest:String,selection_revision:u64,nonce:String,route:WakeRoute}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct WakeAck{wake_digest:String,nonce:String,generation:u64,catalog:String,baseline:String}
pub(super) struct OrdinaryWake{state:PathBuf,pin:(String,String),wake:Wake}
impl OrdinaryWake{
    fn open(base:&BatchAuthority,key:&CatalogKey,policy:&SchedulerPin)->Result<Option<Self>>{Self::open_bound(base,key,&policy.digest,&WakeRoute::Append)}
    pub(super) fn open_bound(base:&BatchAuthority,key:&CatalogKey,scope_digest:&str,route:&WakeRoute)->Result<Option<Self>>{
        absent(&base.state.join(ACK)).context("ordinary wake already completed or unresolved; inspect, never replay")?;
        let file=base.state.join(WAKE);
        match fs::symlink_metadata(&file){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(_)=>{}}
        let wire=read_held(&file)?;let wake:Wake=key.open(WAKE_DOMAIN,"1",&wire)?;
        ensure!(wake.schema==1&&wake.selection_revision==1&&wake.profile_digest==scope_digest&&&wake.route==route&&digest(&wake.nonce),"ordinary wake not the authenticated selected revision");
        let pin=pinned(&file)?;ensure!(pin.1==hash(&wire),"ordinary wake changed");
        Ok(Some(Self{state:base.state.clone(),pin,wake}))
    }
    pub(super) fn require_pin(&self,expected:Option<&(String,String)>)->Result<()>{ensure!(expected.is_none_or(|p|p==&self.pin),"queued wake identity changed during branch admission");Ok(())}
    pub(super) fn check(&self)->Result<()>{
        // Exact private state owner already held by BatchAuthority. Presence
        // means HOLD, including expired, malformed or unrecognized markers.
        absent(&self.state.join("pause.request")).context("marker2 ordinary pause")?;
        absent(&self.state.join("stop.request")).context("marker2 ordinary stop")?;
        ensure!(pinned(&self.state.join(WAKE))?==self.pin,"marker2 wake changed");absent(&self.state.join(ACK))
    }
    pub(super) fn finish(&self,key:&CatalogKey,generation:u64,catalog:&str,baseline:&str)->Result<()>{
        self.check()?;ensure!(generation==2&&digest(catalog)&&digest(baseline),"marker2 terminal scope");
        let ack=WakeAck{wake_digest:self.pin.1.clone(),nonce:self.wake.nonce.clone(),generation,catalog:catalog.into(),baseline:baseline.into()};
        let wire=key.seal(ACK_DOMAIN,"2",&ack)?;let file=self.state.join(ACK);write_once(&file,&wire)?;
        ensure!(read_held(&file)?==wire&&key.open::<WakeAck>(ACK_DOMAIN,"2",&wire)?==ack&&pinned(&self.state.join(WAKE))?==self.pin,"marker2 ordinary terminal readback differs");absent(&self.state.join("pause.request"))?;absent(&self.state.join("stop.request"))?;Ok(())
    }
}
pub(super) fn queue_ordinary(state:&Path,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    queue_ordinary_bound(state,execute,m,None)
}
pub(super) fn queue_ordinary_bound(state:&Path,execute:bool,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    ensure!(execute,"marker2 ordinary wake requires execute");let(public,key,_,base,prior_digest)=open_prior_bound(state,m,family)?;
    absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(super::replacement_cli::PROFILE))?;absent(&base.state.join(ACK))?;
    let path=base.state.join(SCHEDULER_PROFILE);let wire=read_held(&path)?;let policy:SchedulerProfile=key.open(DOMAIN,"1",&wire)?;validate(&base,&policy,&prior_digest)?;
    let pin=pinned(&path)?;ensure!(pin.1==hash(&wire),"ordinary policy changed");
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,&base,&key)?;
    ensure!(session.inspect_next()?==FirstStatus::Empty,"ordinary prior pending");let(_,ch,bh)=session.prior_for_next()?;ensure!(ch==policy.prior_catalog&&bh==policy.prior_baseline,"ordinary prior scope changed");
    let wake=Wake{schema:1,profile_digest:pin.1,selection_revision:1,nonce:fresh_id()?,route:WakeRoute::Append};let sealed=key.seal(WAKE_DOMAIN,"1",&wake)?;
    let file=base.state.join(WAKE);absent(&file)?;let attempt=(||->Result<()>{write_once(&file,&sealed)?;ensure!(read_held(&file)?==sealed&&key.open::<Wake>(WAKE_DOMAIN,"1",&sealed)?==wake,"ordinary wake retained unknown");base.current()?;Ok(())})();if attempt.is_err(){return Ok(serde_json::json!({"schema":1,"status":"held_wake_receipt_unknown","catalog_mutated":false}));}
    Ok(serde_json::json!({"schema":1,"status":"wake_queued","selected_revision":1,"catalog_mutated":false}))
}
pub(super) fn queue_bound(base:&BatchAuthority,key:&CatalogKey,scope_digest:&str,route:WakeRoute)->Result<serde_json::Value>{
    ensure!(digest(scope_digest),"ordinary selected scope invalid");absent(&base.state.join(ACK))?;
    let wake=Wake{schema:1,profile_digest:scope_digest.into(),selection_revision:1,nonce:fresh_id()?,route};let sealed=key.seal(WAKE_DOMAIN,"1",&wake)?;let file=base.state.join(WAKE);absent(&file)?;
    let result=(||->Result<()>{write_once(&file,&sealed)?;ensure!(read_held(&file)?==sealed&&key.open::<Wake>(WAKE_DOMAIN,"1",&sealed)?==wake,"ordinary wake retained unknown");base.current()})();
    Ok(serde_json::json!({"schema":1,"status":if result.is_ok(){"wake_queued"}else{"held_wake_receipt_unknown"},"selected_revision":1,"catalog_mutated":false}))
}
pub(super) fn queued_route(base:&BatchAuthority,key:&CatalogKey)->Result<Option<(WakeRoute,(String,String))>>{
    base.current()?;absent(&base.state.join(ACK)).context("ordinary wake already completed; inspect")?;
    let path=base.state.join(WAKE);match fs::symlink_metadata(&path){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(_)=>{}}
    let wire=read_held(&path)?;let wake:Wake=key.open(WAKE_DOMAIN,"1",&wire)?;ensure!(wake.schema==1&&wake.selection_revision==1&&digest(&wake.profile_digest)&&digest(&wake.nonce),"ordinary queued route invalid");let pin=pinned(&path)?;ensure!(pin.1==hash(&wire),"ordinary queued route drift");base.current()?;Ok(Some((wake.route,pin)))
}
const CONTROL_DOMAIN:&str="packed-marker2-ordinary-idle-control-v1";
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]#[serde(deny_unknown_fields)]
struct ControlMarker{schema:u32,wake_file_id:String,wake_digest:String,wake_nonce:String,action:String}
fn observed_wake(base:&BatchAuthority,key:&CatalogKey)->Result<Option<(Wake,(String,String))>>{
    let path=base.state.join(WAKE);match fs::symlink_metadata(&path){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(_)=>{}}
    let wire=read_held(&path)?;let wake:Wake=key.open(WAKE_DOMAIN,"1",&wire)?;let pin=pinned(&path)?;
    ensure!(wake.schema==1&&wake.selection_revision==1&&digest(&wake.profile_digest)&&digest(&wake.nonce)&&pin.1==hash(&wire),"marker2 wake evidence invalid");
    Ok(Some((wake,pin)))
}
fn observed_control(path:&Path,key:&CatalogKey,expected:&ControlMarker)->Result<bool>{
    match fs::symlink_metadata(path){Err(e)if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(e)=>return Err(e.into()),Ok(_)=>{}}
    let wire=read_held(path)?;let got:ControlMarker=key.open(CONTROL_DOMAIN,&expected.action,&wire)?;ensure!(&got==expected,"marker2 control is not the exact current wake");Ok(true)
}
fn control_marker(wake:&Wake,pin:&(String,String),action:&str)->ControlMarker{ControlMarker{schema:1,wake_file_id:pin.0.clone(),wake_digest:pin.1.clone(),wake_nonce:wake.nonce.clone(),action:action.into()}}
fn verified_prior(base:&BatchAuthority,public:&Public,key:&CatalogKey,prior_digest:&str,wake:&Wake)->Result<()>{
    let session=FreshPackedCatalog::open(&base.repository,public.binding.clone(),&public.repo_id,base,key)?;
    let(_,ch,bh)=session.prior_for_next()?;
    match &wake.route{
        WakeRoute::Append=>{ensure!(session.inspect_next()?==FirstStatus::Empty,"marker2 append state unresolved");let path=base.state.join(SCHEDULER_PROFILE);let wire=read_held(&path)?;let p:SchedulerProfile=key.open(DOMAIN,"1",&wire)?;validate(base,&p,prior_digest)?;ensure!(p.prior_catalog==ch&&p.prior_baseline==bh&&pinned(&path)?.1==wake.profile_digest&&hash(&wire)==wake.profile_digest,"marker2 append grant drift");}
        WakeRoute::Replacement{changed,sibling,prior_catalog,prior_baseline}=>{absent(&base.state.join(SCHEDULER_PROFILE))?;ensure!(session.inspect_replacement()?==FirstStatus::Empty&&&ch==prior_catalog&&&bh==prior_baseline,"marker2 replacement prior drift");super::replacement_cli::verify_idle_wake_scope(base,prior_digest,changed,sibling,&ch,&bh,&wake.profile_digest)?;}
    }base.current()
}
pub(super) fn idle_control(state:&Path,action:&str,execute:bool,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    idle_control_bound(state,action,execute,m,None)
}
pub(super) fn idle_control_bound(state:&Path,action:&str,execute:bool,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    ensure!(execute&&matches!(action,"pause"|"resume"|"stop"),"marker2 explicit control action/execute required");
    let(public,key,_,base,prior_digest)=open_prior_bound(state,m,family)?;absent(&base.state.join(NEXT_PROFILE))?;absent(&base.state.join(super::replacement_cli::PROFILE))?;absent(&base.state.join(ACK))?;
    let(wake,pin)=observed_wake(&base,&key)?.context("marker2 no queued wake")?;verified_prior(&base,&public,&key,&prior_digest,&wake)?;
    let pause=base.state.join("pause.request");let stop=base.state.join("stop.request");let paused=control_marker(&wake,&pin,"pause");let stopped=control_marker(&wake,&pin,"stop");
    let has_pause=observed_control(&pause,&key,&paused)?;let has_stop=observed_control(&stop,&key,&stopped)?;
    if has_stop{ensure!(action=="stop","marker2 stop is sticky; no resume or new wake");}
    let fence=||->Result<()>{base.current()?;ensure!(pinned(&base.state.join(WAKE))?==pin,"marker2 wake changed");verified_prior(&base,&public,&key,&prior_digest,&wake)};
    fence()?;let result=(||->Result<serde_json::Value>{
    if action=="resume"&&has_pause{
        let expected=pinned(&pause)?;let mut f=security::open_move_locked(&pause,false)?;security::private_file_locked(&f)?;security::locked_path_matches(&f,&pause)?;let id=security::locked_id(&f)?;
        let mut bytes=Vec::new();(&mut f).take(CAP as u64+1).read_to_end(&mut bytes)?;let actual:ControlMarker=key.open(CONTROL_DOMAIN,"pause",&bytes)?;
        ensure!(bytes.len()<=CAP&&actual==paused&&expected==(id,hash(&bytes)),"marker2 pause identity changed");fence()?;security::delete_locked(&f)?;drop(f);absent(&pause)?;
    }else if action=="pause"&&!has_pause{write_once(&pause,&key.seal(CONTROL_DOMAIN,"pause",&paused)?)?;}
    else if action=="stop"&&!has_stop{write_once(&stop,&key.seal(CONTROL_DOMAIN,"stop",&stopped)?)?;}
    fence()?;let now_pause=observed_control(&pause,&key,&paused)?;let now_stop=observed_control(&stop,&key,&stopped)?;
    ensure!((action=="pause"&&now_pause&&!now_stop)||(action=="resume"&&!now_pause&&!now_stop)||(action=="stop"&&now_stop),"marker2 control receipt differs");
    Ok(serde_json::json!({"schema":1,"mode":"marker2_ordinary_idle_control","action":action,"status":if now_stop{"stopped"}else if now_pause{"paused"}else{"wake_queued"},"wake_digest":pin.1,"selected_revision":1,"catalog_mutated":false,"background_service":false,"active_pass_control":false}))
    })();match result{Ok(out)=>Ok(out),Err(_)=>Ok(serde_json::json!({"schema":1,"mode":"marker2_ordinary_idle_control","status":"held_control_receipt_unknown","action":action,"catalog_mutated":false,"wake_retained_or_unknown":true,"active_pass_control":false}))}
}
pub(super) fn idle_status(state:&Path,m:&str)->Result<serde_json::Value>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    idle_status_bound(state,m,None)
}
pub(super) fn idle_status_bound(state:&Path,m:&str,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    let(public,key,_,base,prior_digest)=open_prior_bound(state,m,family)?;let mut status="no_wake";let mut wake_digest=None;
    if let Some((wake,pin))=observed_wake(&base,&key)?{wake_digest=Some(pin.1.clone());
        if absent(&base.state.join(ACK)).is_err(){
            let bytes=read_held(&base.state.join(ACK))?;let ack:WakeAck=key.open(ACK_DOMAIN,"2",&bytes)?;
            ensure!(ack.wake_digest==pin.1&&ack.nonce==wake.nonce&&ack.generation==2&&digest(&ack.catalog)&&digest(&ack.baseline),"ordinary terminal receipt invalid");
            status="terminal_receipt_requires_current_readback";
        }else if absent(&base.state.join(NEXT_PROFILE)).is_err()||absent(&base.state.join(super::replacement_cli::PROFILE)).is_err(){status="held_retained_attempt";}
        else{verified_prior(&base,&public,&key,&prior_digest,&wake)?;
            let pause=observed_control(&base.state.join("pause.request"),&key,&control_marker(&wake,&pin,"pause"));let stop=observed_control(&base.state.join("stop.request"),&key,&control_marker(&wake,&pin,"stop"));
            status=match(pause,stop){(_,Ok(true))=>"stopped",(Ok(true),Ok(false))=>"paused",(Ok(false),Ok(false))=>"wake_queued",_=>"held_unqualified_control"};
        }
        ensure!(pinned(&base.state.join(WAKE))?==pin,"marker2 status wake drift");
    }
    base.current()?;Ok(serde_json::json!({"schema":1,"mode":"marker2_ordinary_idle_control","status":status,"repository_id":public.repo_id,"workspace":base.workspace,"state":base.state,"selected_revision":1,"wake_digest":wake_digest,"background_service":false,"active_pass_control":false,"ordinary_v1_activated":false}))
}
