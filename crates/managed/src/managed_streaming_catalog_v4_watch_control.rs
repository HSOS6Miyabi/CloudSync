//! Explicit marker4 watch control, bounded multi-epoch lifecycle, crash
//! reconciliation, and deliberate rearm. Separate private sibling root and
//! append-only sealed records. Stop/pause requests become observed only at the
//! next safe poll boundary; abandoned non-terminal claims require explicit
//! reconciliation after OS-level runner lease and clean repository verification.
use super::*;
use super::super::super::successor::chain::{MAX_CHAIN_GENERATIONS,MAX_CHAIN_HISTORY_MEMBERS};
const DOMAIN:&str="catalog-v4-watch-control-v1";
const ADMISSION_DOMAIN:&str="catalog-v4-watch-profile-admission-v1";
const EVENT_DOMAIN:&str="catalog-v4-watch-control-event-v1";
const INTENT_DOMAIN:&str="catalog-v4-watch-control-intent-v1";
const LOCK:&[u8]=b"V4-watch-control-lock";
const CAP:u64=64;
const LEGACY_MAX_EPOCH:u64=2;
pub(super) const MAX_ORDINARY_EPOCH:u64=8;
const TOTAL_CAP:u64=CAP*MAX_ORDINARY_EPOCH+(MAX_ORDINARY_EPOCH-1);
const MAX_FENCES:u64=MAX_ORDINARY_EPOCH*4;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ControlScope{schema:u32,pub(super) id:String,root_id:String,lock_id:String,witness_dir_id:String,admission_file_id:String,admission_digest:String,profile_id:String,profile_digest:String,
    public_id:String,state_id:String,workspace_id:String,repository_id:String,selected:String,logical_id:String}
impl ControlScope{
    fn current(owner:&Owner,id:String,root_id:String,lock_id:String,witness_dir_id:String,admission:&Blob)->Result<Self>{
        let pin=ProfilePin::current(owner)?;
        ensure!(opaque(&id)&&id.bytes().any(|b|b!=b'0'),"V4 watch control ID");
        Ok(Self{schema:3,id,root_id,lock_id,witness_dir_id,admission_file_id:admission.id.clone(),admission_digest:admission.digest.clone(),profile_id:pin.file_id,profile_digest:pin.digest,public_id:pin.public_id,
            state_id:pin.state_id,workspace_id:pin.workspace_id,repository_id:pin.repository_id,selected:pin.selected,logical_id:pin.logical_id})
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ProfileAdmission{schema:u32,control_id:String,control_path:PathBuf,state_id:String,public_id:String,profile_id:String,profile_digest:String,
    workspace_id:String,repository_id:String,selected:String,logical_id:String}
impl ProfileAdmission{
    fn current(owner:&Owner,control_id:String)->Result<Self>{
        let pin=ProfilePin::current(owner)?;
        ensure!(opaque(&control_id)&&control_id.bytes().any(|b|b!=b'0'),"V4 watch profile admission ID");
        Ok(Self{schema:1,control_id,control_path:fixed_path(owner)?,state_id:pin.state_id,public_id:pin.public_id,
            profile_id:pin.file_id,profile_digest:pin.digest,workspace_id:pin.workspace_id,repository_id:pin.repository_id,
            selected:pin.selected,logical_id:pin.logical_id})
    }
}
#[derive(Clone,Copy,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(rename_all="snake_case")]
pub(super) enum Kind{Claim,Pause,ObservePause,Wake,Stop,ObserveStop,Finish,Rearm,ReconcileStop}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Phase{Ready,Running,PauseRequested,Paused,StopRequested,Stopped,Finished}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ControlEvent{schema:u32,control:String,sequence:u64,previous_id:String,previous_digest:String,claim:Option<String>,kind:Kind,
    #[serde(default,skip_serializing_if="Option::is_none")] rearm:Option<RearmEvidence>,
    #[serde(default,skip_serializing_if="Option::is_none")] reconcile:Option<ReconcileEvidence>}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct RearmEvidence{
    pub(super) schema:u32,pub(super) previous_epoch:u64,pub(super) next_epoch:u64,
    pub(super) terminal_event_id:String,pub(super) terminal_event_digest:String,
    pub(super) terminal_witness_id:String,pub(super) terminal_witness_digest:String,
    pub(super) profile_digest:String,pub(super) data_generation:u64,
    pub(super) catalog_id:String,pub(super) catalog_digest:String,pub(super) baseline_digest:String,
    pub(super) logical_id:String,pub(super) source_id:String,pub(super) source_bytes:u64,pub(super) source_digest:String,
    #[serde(default,skip_serializing_if="Option::is_none")] pub(super) source_changed_since_commit:Option<bool>,
}
impl RearmEvidence{
    fn shape(&self,event:&ControlEvent,epoch:u64)->Result<()>{
        let data_ok=if self.data_generation==0{
            self.catalog_id=="genesis-empty"&&self.catalog_digest=="0".repeat(64)&&self.baseline_digest=="0".repeat(64)
        }else{
            (1..=MAX_CHAIN_GENERATIONS).contains(&self.data_generation)&&!self.catalog_id.is_empty()&&
                opaque(&self.catalog_digest)&&opaque(&self.baseline_digest)
        };
        ensure!(self.schema==1&&self.previous_epoch==epoch&&self.next_epoch==epoch+1&&self.next_epoch<=MAX_ORDINARY_EPOCH&&
            data_ok&&self.terminal_event_id==event.previous_id&&self.terminal_event_digest==event.previous_digest&&
            opaque(&self.terminal_event_digest)&&opaque(&self.terminal_witness_digest)&&opaque(&self.profile_digest)&&
            opaque(&self.logical_id)&&opaque(&self.source_digest)&&!self.terminal_witness_id.is_empty()&&!self.source_id.is_empty(),
            "V4 rearm exact committed generation proof shape");Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct ReconcileEvidence{
    pub(super) schema:u32,pub(super) epoch:u64,pub(super) abandoned_phase:String,pub(super) abandoned_claim:String,
    pub(super) prior_event_id:String,pub(super) prior_event_digest:String,
    pub(super) prior_witness_id:String,pub(super) prior_witness_digest:String,
    pub(super) profile_digest:String,pub(super) data_generation:u64,
    pub(super) catalog_digest:Option<String>,pub(super) baseline_digest:Option<String>,pub(super) logical_id:String,
}
impl ReconcileEvidence{
    fn shape(&self,event:&ControlEvent,epoch:u64,claim:Option<&str>)->Result<()>{
        let data_ok=if self.data_generation==0{
            self.catalog_digest.is_none()&&self.baseline_digest.is_none()
        }else{
            (1..=MAX_CHAIN_GENERATIONS).contains(&self.data_generation)&&
                self.catalog_digest.as_deref().is_some_and(opaque)&&self.baseline_digest.as_deref().is_some_and(opaque)
        };
        ensure!(self.schema==1&&self.epoch==epoch&&(1..=MAX_ORDINARY_EPOCH).contains(&epoch)&&data_ok&&
            matches!(self.abandoned_phase.as_str(),"running"|"pause_requested"|"paused"|"stop_requested")&&
            claim==Some(self.abandoned_claim.as_str())&&opaque(&self.abandoned_claim)&&
            self.prior_event_id==event.previous_id&&self.prior_event_digest==event.previous_digest&&
            opaque(&self.prior_event_digest)&&opaque(&self.prior_witness_digest)&&!self.prior_witness_id.is_empty()&&
            opaque(&self.profile_digest)&&opaque(&self.logical_id),
            "V4 reconcile stop evidence shape");Ok(())
    }
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct EventIntent{schema:u32,control:String,sequence:u64,kind:Kind,previous_id:String,previous_digest:String,event_digest:String,event_bytes:u64}
impl EventIntent{
    fn of(event:&ControlEvent,wire:&[u8])->Self{Self{schema:1,control:event.control.clone(),sequence:event.sequence,kind:event.kind,
        previous_id:event.previous_id.clone(),previous_digest:event.previous_digest.clone(),event_digest:hash(wire),event_bytes:wire.len() as u64}}
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct State{pub(super) phase:Phase,pub(super) sequence:u64,pub(super) claim:Option<String>,
    pub(super) epoch:u64,pub(super) epoch_start:u64,pub(super) fences:std::collections::BTreeSet<String>}
impl State{
    fn initial()->Self{Self{phase:Phase::Ready,sequence:0,claim:None,epoch:1,epoch_start:0,fences:std::collections::BTreeSet::new()}}
    fn step(&self,event:&ControlEvent)->Result<Self>{
        ensure!(event.schema==1&&self.sequence.checked_add(1)==Some(event.sequence)&&event.sequence<=TOTAL_CAP,"V4 watch control sequence");
        let mut fences=self.fences.clone();
        if let Some(name)=fence_name(event.kind,self.epoch){ensure!(fences.insert(name),"V4 repeated sticky control fence");}
        if event.kind==Kind::Rearm{
            ensure!(event.reconcile.is_none(),"V4 rearm event carries reconcile evidence");
            ensure!(matches!(self.phase,Phase::Stopped|Phase::Finished)&&self.claim.is_some()&&event.claim==self.claim&&
                self.epoch<MAX_ORDINARY_EPOCH,"V4 control rearm requires observed terminal live claim");
            event.rearm.as_ref().context("V4 control rearm evidence absent")?.shape(event,self.epoch)?;
            return Ok(Self{phase:Phase::Ready,sequence:event.sequence,claim:None,epoch:self.epoch+1,epoch_start:event.sequence,fences})
        }
        if event.kind==Kind::ReconcileStop{
            ensure!(event.rearm.is_none(),"V4 reconcile event carries rearm evidence");
            ensure!(matches!(self.phase,Phase::Running|Phase::PauseRequested|Phase::Paused|Phase::StopRequested)&&
                self.claim.is_some()&&event.claim==self.claim,"V4 reconcile stop requires abandoned non-terminal claim");
            event.reconcile.as_ref().context("V4 reconcile evidence absent")?.shape(event,self.epoch,self.claim.as_deref())?;
            ensure!(event.sequence-self.epoch_start<=CAP,"V4 watch control epoch event budget");
            return Ok(Self{phase:Phase::Stopped,sequence:event.sequence,claim:self.claim.clone(),
                epoch:self.epoch,epoch_start:self.epoch_start,fences})
        }
        ensure!(event.rearm.is_none()&&event.reconcile.is_none(),"V4 ordinary control event carries rearm/reconcile evidence");
        let next=match (self.phase,event.kind){
            (Phase::Ready,Kind::Claim)=>Phase::Running,
            (Phase::Running,Kind::Pause)=>Phase::PauseRequested,
            (Phase::PauseRequested,Kind::ObservePause)=>Phase::Paused,
            (Phase::Running|Phase::PauseRequested|Phase::Paused,Kind::Wake)=>Phase::Running,
            (Phase::Ready|Phase::Running|Phase::PauseRequested|Phase::Paused,Kind::Stop)=>Phase::StopRequested,
            (Phase::StopRequested,Kind::ObserveStop)=>Phase::Stopped,
            (Phase::Running|Phase::Paused,Kind::Finish)=>Phase::Finished,
            _=>anyhow::bail!("V4 watch control transition refused; no replay/terminal resume"),
        };
        let claim=if event.kind==Kind::Claim{
            ensure!(self.claim.is_none()&&event.claim.as_deref().is_some_and(|s|opaque(s)&&s.bytes().any(|b|b!=b'0')),"V4 watch control claim");
            event.claim.clone()
        }else{ensure!(event.claim==self.claim,"V4 watch control claim drift");self.claim.clone()};
        // Reserve durable room for an explicit stop and its observation. No
        // pruning to regain room; terminal control roots are retained.
        let limit=match event.kind{Kind::Stop=>CAP-1,Kind::ObserveStop=>CAP,_=>CAP-2};
        ensure!(event.sequence-self.epoch_start<=limit,"V4 watch control event budget; stop only");
        Ok(Self{phase:next,sequence:event.sequence,claim,epoch:self.epoch,epoch_start:self.epoch_start,fences})
    }
}
// A scheduler claim is in-process only. Never serialize or reconstruct it
// from historical events to restart a crashed/previous watcher.
pub(super) struct Claim{pub(super) control:String,pub(super) id:String,pub(super) epoch:u64}
#[derive(Debug,PartialEq,Eq)]
pub(super) enum AppendOutcome{DurablyRecorded(State),UncertainAfterAttempt}
pub(super) struct Control<'a>{pub(super) owner:&'a Owner,pub(super) key:&'a CatalogKey,pub(super) root:PathBuf,lease:RootLease,witness_root:PathBuf,witness_lease:RootLease,lock:File,pub(super) scope:ControlScope,marker:Blob,admission:Blob}
pub(super) struct Head{pub(super) state:State,pub(super) previous_id:String,pub(super) previous_digest:String,pub(super) previous_witness:Option<(String,String)>,held:Vec<Blob>,witnesses:Vec<Blob>}
fn event_name(n:u64)->String{format!("event-{n:020}.sealed")}
fn intent_name(n:u64)->String{format!("intent-{n:020}.sealed")}
fn witness_name(n:u64)->String{format!("witness-{n:020}.sealed")}
fn fence_name(kind:Kind,epoch:u64)->Option<String>{
    match(kind,epoch){
        (Kind::Claim,1)=>Some("claim-fence.sealed".into()),
        (Kind::Stop,1)=>Some("stop-fence.sealed".into()),
        (Kind::Claim,e) if (2..=MAX_ORDINARY_EPOCH).contains(&e)=>Some(format!("claim-fence-{e:020}.sealed")),
        (Kind::Stop,e) if (2..=MAX_ORDINARY_EPOCH).contains(&e)=>Some(format!("stop-fence-{e:020}.sealed")),
        (Kind::Rearm,e) if (1..MAX_ORDINARY_EPOCH).contains(&e)=>Some(format!("rearm-fence-{:020}.sealed",e+1)),
        (Kind::ReconcileStop,e) if (1..=MAX_ORDINARY_EPOCH).contains(&e)=>Some(format!("reconcile-fence-{e:020}.sealed")),
        _=>None,
    }
}
fn is_valid_fence_name(name:&str)->bool{
    if name=="claim-fence.sealed"||name=="stop-fence.sealed"{return true;}
    for e in 1..=MAX_ORDINARY_EPOCH{
        if name==format!("reconcile-fence-{e:020}.sealed"){return true;}
        if e>=2&&(name==format!("claim-fence-{e:020}.sealed")||name==format!("stop-fence-{e:020}.sealed")||name==format!("rearm-fence-{e:020}.sealed")){
            return true;
        }
    }
    false
}
// One persistent admission namespace per physical marker4 state, not per
// user-chosen path or mutable profile digest. Any occupied/incomplete root
// reserves the selected profile until a future explicitly qualified release.
pub(super) fn fixed_path(owner:&Owner)->Result<PathBuf>{
    owner.current()?;let parent=owner.state.parent().context("V4 watch control state parent")?;
    ensure!(parent.canonicalize()?==parent,"V4 watch control canonical state parent");
    let name=hash(format!("CS/V4/watch-profile-control/v1/{}",owner.state_id).as_bytes());
    Ok(parent.join(format!(".cloudsync-v4-watch-{}",&name[..32])))
}
pub(super) fn runner_lock_path(owner:&Owner)->Result<PathBuf>{
    owner.current()?;let parent=owner.state.parent().context("V4 watch runner state parent")?;
    ensure!(parent.canonicalize()?==parent,"V4 watch runner canonical state parent");
    let name=hash(format!("CS/V4/watch-profile-runner/v1/{}",owner.state_id).as_bytes());
    Ok(parent.join(format!(".cloudsync-v4-runner-{}.lock",&name[..32])))
}
// A cold read creates an output file. It remains available while paused or
// stopped, but cannot poison the exact private control/witness census.
// An absent opt-in does not reserve otherwise unrelated legacy output paths.
pub(super) fn ensure_cold_output_disjoint(owner:&Owner,parent:&Path)->Result<()>{
    let fixed=fixed_path(owner)?;
    let runner=runner_lock_path(owner)?;
    let occupied=|p:&Path|->Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}};
    if occupied(&owner.state.join(WATCH_ADMISSION))?||occupied(&fixed)?||occupied(&runner)?{
        ensure!(!parent.starts_with(&fixed)&&!fixed.starts_with(parent)&&!parent.starts_with(&runner)&&parent!=runner,
            "V4 cold output overlaps fixed profile control admission");
    }
    Ok(())
}
pub(super) fn ensure_uncontrolled_mutation(owner:&Owner)->Result<()>{
    let path=fixed_path(owner)?;
    absent(&owner.state.join(WATCH_ADMISSION)).context("V4 profile admission marker retained; no legacy/manual mutation")?;
    absent(&path).context("V4 profile has explicit control admission; use its live controlled watcher, no legacy/manual mutation")
}
pub(super) fn ensure_controlled_mutation(owner:&Owner,key:&CatalogKey,claim:&Claim)->Result<()>{
    let path=fixed_path(owner)?;let control=Control::open(owner,key,&path)?;let state=control.head()?.state;
    ensure!(state.phase==Phase::Running&&claim.control==control.scope.id&&state.epoch==claim.epoch&&state.claim.as_deref()==Some(claim.id.as_str()),
        "V4 profile mutation requires exact live Running control claim");
    Ok(())
}
fn target(owner:&Owner,path:&Path,new:bool)->Result<PathBuf>{
    owner.current()?;
    let expected=fixed_path(owner)?;
    let path=if new{security::new_path(path)?}else{security::existing_dir(path)?};
    ensure!(path==expected,"V4 watch control must use fixed profile admission path: {}",expected.display());
    let(p,_)=owner.profile.as_ref().context("V4 watch control authenticated owner")?;
    disjoint(&[&path,&p.workspace,&p.state,&p.repository])?;
    v4_cold_output_budget(&path.join(event_name(CAP)))?;v4_cold_output_budget(&path.join("witnesses").join(witness_name(CAP)))?;Ok(path)
}
pub(super) fn initialize(owner:&Owner,key:&CatalogKey,path:&Path)->Result<()>{
    let path=target(owner,path,true)?;let parent=RootLease::open(path.parent().context("control parent")?)?;
    ensure!(key.binding==owner.public.binding&&key.repo_id==owner.public.repo_id,"V4 watch control wrong key");
    owner.current()?;parent.verify()?;
    // First immutable state marker is the persistent opt-in fence, even if
    // the sibling control directory is missing or its creation fails.
    let admission_path=owner.state.join(WATCH_ADMISSION);absent(&admission_path)?;
    v4_cold_output_budget(&admission_path)?;
    let scope_admission=ProfileAdmission::current(owner,fresh_id()?)?;
    let admission_wire=key.seal(ADMISSION_DOMAIN,&owner.public.repo_id,&scope_admission)?;
    ensure!(admission_wire.len()<=65536,"V4 profile admission marker extent");
    let mut admission=Blob::create(admission_path,&owner.state_lease,&admission_wire)?;
    ensure!(admission.read(&owner.state_lease)?==admission_wire,"V4 profile admission marker readback");
    owner.current()?;security::create_private(&path)?;let lease=RootLease::open(&path)?;
    exact_names(&path,&[])?;
    let lock=Blob::create(path.join("control.lock"),&lease,LOCK)?;let lock_id=lock.id.clone();drop(lock);
    let witness=path.join("witnesses");security::create_private(&witness)?;let witness_lease=RootLease::open(&witness)?;
    exact_names(&witness,&[])?;
    let scope=ControlScope::current(owner,scope_admission.control_id.clone(),security::identity(&path,true)?,lock_id,security::identity(&witness,true)?,&admission)?;
    let wire=key.seal(DOMAIN,&scope.id,&scope)?;
    // Marker includes untrusted lookup ID only to choose AAD; sealed scope
    // is independently requalified against the actual current owner on open.
    let marker=serde_json::to_vec(&(scope.id.clone(),wire))?;ensure!(marker.len()<=65536,"V4 watch control marker extent");
    drop(Blob::create(path.join("control.sealed"),&lease,&marker)?);
    exact_names(&path,&["control.lock","control.sealed","witnesses"])?;owner.current()?;admission.check(&owner.state_lease)?;lease.verify()?;witness_lease.verify()?;parent.verify()?;Ok(())
}
impl<'a> Control<'a>{
    pub(super) fn open(owner:&'a Owner,key:&'a CatalogKey,path:&Path)->Result<Self>{
        let root=target(owner,path,false)?;let lease=RootLease::open(&root)?;
        ensure!(key.binding==owner.public.binding&&key.repo_id==owner.public.repo_id,"V4 watch control wrong key");
        let(admission,aw)=Blob::open(owner.state.join(WATCH_ADMISSION),&owner.state_lease,65536)?;
        let admitted:ProfileAdmission=key.open(ADMISSION_DOMAIN,&owner.public.repo_id,&aw)?;
        ensure!(admitted==ProfileAdmission::current(owner,admitted.control_id.clone())?&&admitted.control_path==root,
            "V4 profile admission owner/path changed");
        let lock_path=root.join("control.lock");let mut lock=security::existing_exclusive_lock(&lock_path)?;
        security::private_file_locked(&lock)?;let lock_id=security::locked_id(&lock)?;
        let mut body=vec![0;LOCK.len()];lock.read_exact(&mut body)?;
        ensure!(body==LOCK&&lock.read(&mut [0])?==0,"V4 watch control lock bytes");
        let(marker,raw)=Blob::open(root.join("control.sealed"),&lease,65536)?;
        let(id,wire):(String,Vec<u8>)=serde_json::from_slice(&raw)?;
        ensure!(opaque(&id)&&wire.len()<=META_CAP,"V4 watch control sealed marker shape");
        let scope:ControlScope=key.open(DOMAIN,&id,&wire)?;
        let witness_root=root.join("witnesses");let witness_lease=RootLease::open(&witness_root)?;
        ensure!(id==admitted.control_id&&scope==ControlScope::current(owner,id,security::identity(&root,true)?,lock_id,security::identity(&witness_root,true)?,&admission)?,
            "V4 watch control owner changed");
        let value=Self{owner,key,root,lease,witness_root,witness_lease,lock,scope,marker,admission};value.guard()?;value.head()?;Ok(value)
    }
    fn guard(&self)->Result<()>{
        self.owner.current()?;self.lease.verify()?;self.witness_lease.verify()?;self.marker.check(&self.lease)?;self.admission.check(&self.owner.state_lease)?;
        security::private_file_locked(&self.lock)?;security::locked_path_matches(&self.lock,&self.root.join("control.lock"))?;
        ensure!(security::locked_id(&self.lock)?==self.scope.lock_id&&security::identity(&self.root,true)?==self.scope.root_id&&
            security::identity(&self.witness_root,true)?==self.scope.witness_dir_id&&
            self.scope==ControlScope::current(self.owner,self.scope.id.clone(),self.scope.root_id.clone(),self.scope.lock_id.clone(),self.scope.witness_dir_id.clone(),&self.admission)?,
            "V4 watch control held owner changed");Ok(())
    }
    fn census(&self,count:u64,fences:&std::collections::BTreeSet<String>)->Result<()>{
        ensure!(count<=TOTAL_CAP&&fences.iter().all(|name|is_valid_fence_name(name.as_str())),"V4 watch control census bound");
        let mut names=vec!["control.lock".to_owned(),"control.sealed".to_owned(),"witnesses".to_owned()];
        names.extend((1..=count).map(event_name));names.extend((1..=count).map(intent_name));
        names.extend(fences.iter().cloned());
        let refs:Vec<_>=names.iter().map(String::as_str).collect();exact_names(&self.root,&refs)?;
        let names:Vec<_>=(1..=count).map(witness_name).collect();
        let refs:Vec<_>=names.iter().map(String::as_str).collect();exact_names(&self.witness_root,&refs)
    }
    pub(super) fn head(&self)->Result<Head>{
        self.guard()?;
        // Count bounded entries; no unknown/staging names or holes accepted.
        let mut count=0u64;let mut fences=std::collections::BTreeSet::new();
        for entry in fs::read_dir(&self.root)?{
            let name=entry?.file_name().into_string().map_err(|_|anyhow::anyhow!("V4 control nonunicode census"))?;
            count+=1;ensure!(count<=TOTAL_CAP*2+3+MAX_FENCES,"V4 watch control entry bound");
            if is_valid_fence_name(&name){ensure!(fences.insert(name),"V4 duplicate control fence");}
        }
        let fixed=3+fences.len() as u64;
        ensure!(count>=fixed&&(count-fixed)%2==0,"V4 watch control partial event or marker missing");
        let count=(count-fixed)/2;self.census(count,&fences)?;
        let mut state=State::initial();let mut previous_id=self.marker.id.clone();let mut previous_digest=self.marker.digest.clone();
        let mut held=Vec::new();let mut witnesses=Vec::new();let mut previous_witness:Option<(String,String)>=None;
        for sequence in 1..=count{
            let(blob,wire)=Blob::open(self.root.join(event_name(sequence)),&self.lease,65536)?;
            let context=format!("{}/{}",self.scope.id,sequence);
            let event:ControlEvent=self.key.open(EVENT_DOMAIN,&context,&wire)?;
            let(intent,intent_wire)=Blob::open(self.root.join(intent_name(sequence)),&self.lease,65536)?;
            let expected=EventIntent::of(&event,&wire);
            let(witness,ww)=Blob::open(self.witness_root.join(witness_name(sequence)),&self.witness_lease,65536)?;
            ensure!(ww==intent_wire&&self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&ww)?==expected,"V4 independent transition witness differs");
            if let Some(proof)=&event.rearm{
                ensure!(previous_witness.as_ref().is_some_and(|(id,digest)|id==&proof.terminal_witness_id&&digest==&proof.terminal_witness_digest)&&
                    proof.profile_digest==self.scope.profile_digest&&proof.logical_id==self.scope.logical_id,
                    "V4 rearm retained terminal witness/profile mismatch");
            }
            if let Some(proof)=&event.reconcile{
                ensure!(previous_witness.as_ref().is_some_and(|(id,digest)|id==&proof.prior_witness_id&&digest==&proof.prior_witness_digest)&&
                    proof.profile_digest==self.scope.profile_digest&&proof.logical_id==self.scope.logical_id,
                    "V4 reconcile retained witness/profile mismatch");
            }
            previous_witness=Some((witness.id.clone(),witness.digest.clone()));witnesses.push(witness);
            ensure!(self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&intent_wire)?==expected,"V4 watch control immutable event intent differs");
            if let Some(name)=fence_name(event.kind,state.epoch){
                let(fence,fence_wire)=Blob::open(self.root.join(name),&self.lease,65536)?;
                ensure!(fence_wire==intent_wire&&self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&fence_wire)?==expected,
                    "V4 watch control sticky claim/stop fence differs");
                held.push(fence);
            }
            held.push(intent);
            ensure!(event.control==self.scope.id&&event.sequence==sequence&&event.previous_id==previous_id&&event.previous_digest==previous_digest,
                "V4 watch control exact retained event chain");
            state=state.step(&event)?;
            previous_id=blob.id.clone();previous_digest=blob.digest.clone();held.push(blob);
        }
        ensure!(fences==state.fences,"V4 watch control missing retained epoch claim/stop/rearm event");
        let mut ids=std::collections::BTreeSet::new();
        ensure!(ids.insert(self.scope.lock_id.as_str())&&ids.insert(self.marker.id.as_str())&&ids.insert(self.admission.id.as_str()),"V4 watch control aliased marker/lock/admission");
        self.guard()?;self.census(count,&fences)?;
        for blob in &held{blob.check(&self.lease)?;ensure!(ids.insert(blob.id.as_str()),"V4 watch control aliased event/fence/intent");}
        for blob in &witnesses{blob.check(&self.witness_lease)?;ensure!(ids.insert(blob.id.as_str()),"V4 watch control aliased independent witness");}
        Ok(Head{state,previous_id,previous_digest,previous_witness,held,witnesses})
    }
    fn append(&self,head:Head,kind:Kind,claim:Option<String>)->Result<AppendOutcome>{self.append_full(head,kind,claim,None,None)}
    fn append_event(&self,head:Head,kind:Kind,claim:Option<String>,rearm:Option<RearmEvidence>)->Result<AppendOutcome>{
        self.append_full(head,kind,claim,rearm,None)
    }
    pub(super) fn append_full(&self,head:Head,kind:Kind,claim:Option<String>,rearm:Option<RearmEvidence>,reconcile:Option<ReconcileEvidence>)->Result<AppendOutcome>{
        let event=ControlEvent{schema:1,control:self.scope.id.clone(),sequence:head.state.sequence+1,previous_id:head.previous_id.clone(),
            previous_digest:head.previous_digest.clone(),claim,kind,rearm,reconcile};
        let next=head.state.step(&event)?;
        if let Some(proof)=&event.rearm{
            ensure!(head.previous_witness.as_ref().is_some_and(|(id,digest)|id==&proof.terminal_witness_id&&digest==&proof.terminal_witness_digest)&&
                proof.profile_digest==self.scope.profile_digest&&proof.logical_id==self.scope.logical_id,
                "V4 rearm before-append retained terminal witness");
        }
        if let Some(proof)=&event.reconcile{
            ensure!(head.previous_witness.as_ref().is_some_and(|(id,digest)|id==&proof.prior_witness_id&&digest==&proof.prior_witness_digest)&&
                proof.profile_digest==self.scope.profile_digest&&proof.logical_id==self.scope.logical_id,
                "V4 reconcile before-append retained witness");
        }
        let context=format!("{}/{}",self.scope.id,event.sequence);
        let wire=self.key.seal(EVENT_DOMAIN,&context,&event)?;
        let issued=EventIntent::of(&event,&wire);let iw=self.key.seal(INTENT_DOMAIN,&context,&issued)?;
        ensure!(wire.len()<=65536&&iw.len()<=65536,"V4 watch control event extent");
        self.guard()?;self.census(head.state.sequence,&head.state.fences)?;
        for blob in &head.held{blob.check(&self.lease)?;}for blob in &head.witnesses{blob.check(&self.witness_lease)?;}
        let path=self.root.join(event_name(event.sequence));let intent_path=self.root.join(intent_name(event.sequence));
        let witness_path=self.witness_root.join(witness_name(event.sequence));absent(&path)?;absent(&intent_path)?;absent(&witness_path)?;
        let fence_target=fence_name(kind,head.state.epoch);
        if let Some(name)=&fence_target{absent(&self.root.join(name))?;}
        // From the FIRST fence/intent write onward no replay or cleanup.
        // A lone witness, event or missing sticky terminal fence holds.
        let result=(||->Result<()>{
            let mut witness=Blob::create(witness_path,&self.witness_lease,&iw)?;
            ensure!(witness.read(&self.witness_lease)?==iw,"V4 independent transition witness readback");
            let fence=if let Some(name)=&fence_target{Some(Blob::create(self.root.join(name),&self.lease,&iw)?)}else{None};
            let mut intent=Blob::create(intent_path,&self.lease,&iw)?;
            ensure!(intent.read(&self.lease)?==iw&&self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&iw)?==issued,"V4 control intent readback");
            let mut blob=Blob::create(path,&self.lease,&wire)?;
            ensure!(blob.read(&self.lease)?==wire&&self.key.open::<ControlEvent>(EVENT_DOMAIN,&context,&wire)?==event,
                "V4 watch control event readback");
            self.guard()?;self.census(event.sequence,&next.fences)?;
            for prior in &head.held{prior.check(&self.lease)?;}for prior in &head.witnesses{prior.check(&self.witness_lease)?;}
            witness.check(&self.witness_lease)?;intent.check(&self.lease)?;if let Some(fence)=fence{fence.check(&self.lease)?;}blob.check(&self.lease)
        })();
        Ok(if result.is_ok(){AppendOutcome::DurablyRecorded(next)}else{AppendOutcome::UncertainAfterAttempt})
    }
    fn with_rearm_first_evidence<T>(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>,
        use_evidence:impl FnOnce(Head,RearmEvidence,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        let head=self.head()?;
        ensure!(head.state.epoch==1&&head.state.epoch<LEGACY_MAX_EPOCH&&matches!(head.state.phase,Phase::Stopped|Phase::Finished)&&head.state.claim.is_some(),
            "V4 rearm requires first epoch exact observed terminal; no replay");
        let(terminal_witness_id,terminal_witness_digest)=head.previous_witness.clone().context("V4 rearm retained terminal witness")?;
        let(p,blob)=self.owner.profile.as_ref().context("V4 rearm authenticated profile")?;
        material_matches(p,material)?;
        let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,self.owner,&p.route,REVISION)?;
        store.with_committed_context(self.key,&p.route,REVISION,&p.selected,&p.logical_id,&p.state.join(JOURNAL),&p.workspace_id,material,
            ||self.guard(),|row,selected,baseline,group,manifest,baseline_digest,verify|{
                with_current_manifest_proof(group,&p.route,&p.public.binding,&p.public.repo_id,row,&selected.transform,manifest,codec,
                    |_,members|{
                        let source=p.workspace.join(&p.selected);
                        v4_resident_metadata(&security::ordinary(&source,false)?)?;
                        ensure!(source.canonicalize()?==source,"V4 rearm original source canonical");
                        let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                        let mut file=source_guard.open_reader()?;
                        let source_id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
                        let check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;self.guard()?;verify()?;members()?;
                            security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                            v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                            ensure!(security::locked_id(f)?==source_id&&source_id==selected.source_id&&meta.len()==bytes,
                                "V4 rearm original source identity/extent changed");Ok(())};
                        check(&file)?;
                        ensure!(bytes==row.logical_bytes,"V4 first rearm requires unchanged committed source");
                        let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
                        while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
                        ensure!(file.read(&mut [0])?==0,"V4 rearm original source EOF");
                        let digest=h.finalize().to_hex().to_string();check(&file)?;
                        ensure!(digest==row.logical_digest,"V4 first rearm requires exact committed source bytes");
                        let evidence=RearmEvidence{schema:1,previous_epoch:1,next_epoch:2,terminal_event_id:head.previous_id.clone(),
                            terminal_event_digest:head.previous_digest.clone(),terminal_witness_id,terminal_witness_digest,
                            profile_digest:blob.digest.clone(),data_generation:1,catalog_id:baseline.catalog_file_id.clone(),
                            catalog_digest:baseline.catalog_digest.clone(),baseline_digest:baseline_digest.to_owned(),logical_id:row.logical_id.clone(),
                            source_id:source_id.clone(),source_bytes:bytes,source_digest:digest,source_changed_since_commit:None};
                        let qualify=||check(&file);qualify()?;
                        let result=use_evidence(head,evidence,&qualify)?;qualify()?;Ok(result)
                    })
            })
    }
    fn review_rearm_first(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>)->Result<RearmEvidence>{
        self.with_rearm_first_evidence(codec,material,|_,evidence,verify|{verify()?;Ok(evidence)})
    }
    fn rearm_first(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>,terminal:&str,catalog:&str,baseline:&str)
        ->Result<AppendOutcome>{
        ensure!(opaque(terminal)&&opaque(catalog)&&opaque(baseline),"V4 rearm exact reviewed digests required");
        let attempted=std::cell::Cell::new(false);
        let result=self.with_rearm_first_evidence(codec,material,|head,evidence,verify|{
            ensure!(evidence.terminal_event_digest==terminal&&evidence.catalog_digest==catalog&&evidence.baseline_digest==baseline,
                "V4 rearm reviewed terminal/data predecessor differs");
            verify()?;let claim=head.state.claim.clone();attempted.set(true);
            self.append_event(head,Kind::Rearm,claim,Some(evidence))
        });
        match result{Ok(value)=>Ok(value),Err(_) if attempted.get()=>Ok(AppendOutcome::UncertainAfterAttempt),Err(e)=>Err(e)}
    }
    fn with_rearm_later_evidence<T>(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>,generation:u64,
        use_evidence:impl FnOnce(Head,RearmEvidence,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        ensure!(matches!(generation,2|3),"V4 later rearm exact data generation2 or3 required");
        let head=self.head()?;
        ensure!(head.state.epoch==1&&head.state.epoch<LEGACY_MAX_EPOCH&&matches!(head.state.phase,Phase::Stopped|Phase::Finished)&&head.state.claim.is_some(),
            "V4 later rearm requires first epoch exact observed terminal; no replay");
        let(terminal_witness_id,terminal_witness_digest)=head.previous_witness.clone().context("V4 rearm retained terminal witness")?;
        let(p,blob)=self.owner.profile.as_ref().context("V4 later rearm authenticated profile")?;material_matches(p,material)?;
        let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,self.owner,&p.route,REVISION)?;
        store.with_rearm_later_data(self.key,&p.route,REVISION,&p.selected,&p.logical_id,generation,&p.workspace_id,&p.state.join(JOURNAL),
            &blob.digest,material,codec,||self.guard(),|data,verify|{
                verify()?;ensure!(data.generation==generation&&data.logical_id==p.logical_id,"V4 later rearm exact current data proof");
                let source=p.workspace.join(&p.selected);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                ensure!(source.canonicalize()?==source,"V4 later rearm original source canonical");
                let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                let mut file=source_guard.open_reader()?;
                let source_id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
                let check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;self.guard()?;verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                    v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                    ensure!(security::locked_id(f)?==source_id&&data.source_id==source_id&&meta.len()==bytes,
                        "V4 later rearm original source identity/extent changed");Ok(())};
                check(&file)?;ensure!(bytes==data.logical_bytes,"V4 later rearm requires unchanged committed source");
                let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
                while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
                ensure!(file.read(&mut [0])?==0,"V4 later rearm source exact EOF");
                let digest=h.finalize().to_hex().to_string();check(&file)?;
                ensure!(digest==data.logical_digest,"V4 later rearm committed source digest changed");
                let evidence=RearmEvidence{schema:1,previous_epoch:1,next_epoch:2,terminal_event_id:head.previous_id.clone(),
                    terminal_event_digest:head.previous_digest.clone(),terminal_witness_id,terminal_witness_digest,
                    profile_digest:blob.digest.clone(),data_generation:generation,catalog_id:data.catalog_id.clone(),
                    catalog_digest:data.catalog_digest.clone(),baseline_digest:data.baseline_digest.clone(),logical_id:data.logical_id.clone(),
                    source_id:source_id.clone(),source_bytes:bytes,source_digest:digest,source_changed_since_commit:None};
                let qualify=||check(&file);qualify()?;let result=use_evidence(head,evidence,&qualify)?;qualify()?;Ok(result)
            })
    }
    fn review_rearm_later(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>,generation:u64)->Result<RearmEvidence>{
        self.with_rearm_later_evidence(codec,material,generation,|_,evidence,verify|{verify()?;Ok(evidence)})
    }
    fn rearm_later(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>,generation:u64,
        terminal:&str,catalog:&str,baseline:&str)->Result<AppendOutcome>{
        ensure!(matches!(generation,2|3)&&opaque(terminal)&&opaque(catalog)&&opaque(baseline),"V4 later rearm exact reviewed seals required");
        let attempted=std::cell::Cell::new(false);
        let result=self.with_rearm_later_evidence(codec,material,generation,|head,evidence,verify|{
            ensure!(evidence.data_generation==generation&&evidence.terminal_event_digest==terminal&&evidence.catalog_digest==catalog&&
                evidence.baseline_digest==baseline,"V4 later rearm reviewed predecessor differs");
            verify()?;let claim=head.state.claim.clone();attempted.set(true);
            self.append_event(head,Kind::Rearm,claim,Some(evidence))
        });
        match result{Ok(value)=>Ok(value),Err(_) if attempted.get()=>Ok(AppendOutcome::UncertainAfterAttempt),Err(e)=>Err(e)}
    }
    pub(super) fn with_ordinary_rearm_evidence<T>(&self,codec:&LargeChunkManifestCodecV4,material:Option<&ContentKeyMaterial<'_>>,
        use_evidence:impl FnOnce(Head,RearmEvidence,&dyn Fn()->Result<()>)->Result<T>)->Result<T>{
        let head=self.head()?;
        ensure!(head.state.epoch<MAX_ORDINARY_EPOCH&&matches!(head.state.phase,Phase::Stopped|Phase::Finished)&&head.state.claim.is_some(),
            "V4 ordinary rearm requires observed terminal epoch below max epoch ceiling; no replay");
        let(terminal_witness_id,terminal_witness_digest)=head.previous_witness.clone().context("V4 ordinary rearm retained terminal witness")?;
        let(p,blob)=self.owner.profile.as_ref().context("V4 ordinary rearm authenticated profile")?;material_matches(p,material)?;
        let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,self.owner,&p.route,REVISION)?;
        let inspected=store.inspect_committed_state(self.key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
            &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||self.guard())?;
        if inspected.generation==0{
            let source=p.workspace.join(&p.selected);v4_resident_metadata(&security::ordinary(&source,false)?)?;
            ensure!(source.canonicalize()?==source,"V4 ordinary rearm genesis source canonical");
            let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
            let mut file=source_guard.open_reader()?;
            let source_id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
            ensure!(bytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 ordinary rearm source extent");
            let check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;self.guard()?;store.guard()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                ensure!(security::locked_id(f)?==source_id&&meta.len()==bytes,"V4 ordinary rearm source changed");Ok(())};
            check(&file)?;
            let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
            while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
            ensure!(file.read(&mut [0])?==0,"V4 ordinary rearm source EOF");
            let digest=h.finalize().to_hex().to_string();check(&file)?;
            let prev_epoch=head.state.epoch;
            let evidence=RearmEvidence{schema:1,previous_epoch:prev_epoch,next_epoch:prev_epoch+1,
                terminal_event_id:head.previous_id.clone(),terminal_event_digest:head.previous_digest.clone(),
                terminal_witness_id,terminal_witness_digest,profile_digest:blob.digest.clone(),data_generation:0,
                catalog_id:"genesis-empty".into(),catalog_digest:"0".repeat(64),baseline_digest:"0".repeat(64),
                logical_id:p.logical_id.clone(),source_id:source_id.clone(),source_bytes:bytes,source_digest:digest,
                source_changed_since_commit:Some(true)};
            let qualify=||check(&file);qualify()?;let out=use_evidence(head,evidence,&qualify)?;qualify()?;return Ok(out);
        }
        store.with_rearm_any_data(self.key,&p.route,REVISION,&p.selected,&p.logical_id,inspected.generation,&p.workspace_id,
            &p.state.join(JOURNAL),&blob.digest,material,codec,||self.guard(),|data,retained_members,verify|{
                verify()?;ensure!(data.generation==inspected.generation&&data.logical_id==p.logical_id,"V4 ordinary rearm data witness mismatch");
                let source=p.workspace.join(&p.selected);v4_resident_metadata(&security::ordinary(&source,false)?)?;
                ensure!(source.canonicalize()?==source,"V4 ordinary rearm original source canonical");
                let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;
                let mut file=source_guard.open_reader()?;
                let source_id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
                ensure!(bytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 ordinary rearm source size bound");
                let check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;self.guard()?;verify()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
                    v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
                    ensure!(security::locked_id(f)?==source_id&&data.source_id==source_id&&meta.len()==bytes,
                        "V4 ordinary rearm original source identity/extent changed");Ok(())};
                check(&file)?;
                let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
                while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
                ensure!(file.read(&mut [0])?==0,"V4 ordinary rearm source exact EOF");
                let digest=h.finalize().to_hex().to_string();check(&file)?;
                let changed=digest!=data.logical_digest||bytes!=data.logical_bytes;
                if !changed{ensure!(bytes==data.logical_bytes&&digest==data.logical_digest,"V4 ordinary rearm unchanged extent mismatch");}
                else{
                    ensure!(data.generation<MAX_CHAIN_GENERATIONS,"V4 ordinary rearm changed source exceeds 8-generation retention limit");
                    ensure!(retained_members.checked_add(128).is_some_and(|n|n<=MAX_CHAIN_HISTORY_MEMBERS),
                        "V4 ordinary rearm changed source exceeds 512-member retention limit");
                }
                let prev_epoch=head.state.epoch;
                let evidence=RearmEvidence{schema:1,previous_epoch:prev_epoch,next_epoch:prev_epoch+1,
                    terminal_event_id:head.previous_id.clone(),terminal_event_digest:head.previous_digest.clone(),
                    terminal_witness_id,terminal_witness_digest,profile_digest:blob.digest.clone(),data_generation:data.generation,
                    catalog_id:data.catalog_id.clone(),catalog_digest:data.catalog_digest.clone(),baseline_digest:data.baseline_digest.clone(),
                    logical_id:data.logical_id.clone(),source_id:source_id.clone(),source_bytes:bytes,source_digest:digest,
                    source_changed_since_commit:Some(changed)};
                let qualify=||check(&file);qualify()?;let out=use_evidence(head,evidence,&qualify)?;qualify()?;Ok(out)
            })
    }
    pub(super) fn claim(&self)->Result<(AppendOutcome,Option<Claim>)>{
        self.claim_correlated(fresh_id()?)
    }
    pub(super) fn claim_correlated(&self,id:String)->Result<(AppendOutcome,Option<Claim>)>{
        ensure!(opaque(&id)&&id.bytes().any(|b|b!=b'0'),"invalid launch correlation");
        let head=self.head()?;let epoch=head.state.epoch;
        let result=self.append(head,Kind::Claim,Some(id.clone()))?;
        let token=matches!(&result,AppendOutcome::DurablyRecorded(_)).then(||Claim{control:self.scope.id.clone(),id,epoch});
        Ok((result,token))
    }
    pub(super) fn request(&self,kind:Kind)->Result<AppendOutcome>{
        ensure!(matches!(kind,Kind::Pause|Kind::Wake|Kind::Stop),"V4 watch control request kind");
        let head=self.head()?;let claim=head.state.claim.clone();self.append(head,kind,claim)
    }
    pub(super) fn observe(&self,claim:&Claim,kind:Kind)->Result<AppendOutcome>{
        ensure!(matches!(kind,Kind::ObservePause|Kind::ObserveStop|Kind::Finish),"V4 watch control observation kind");
        let head=self.head()?;
        ensure!(claim.control==self.scope.id&&head.state.epoch==claim.epoch&&head.state.claim.as_deref()==Some(claim.id.as_str()),
            "V4 watch control scheduler claim drift");
        self.append(head,kind,Some(claim.id.clone()))
    }
}

pub(super) fn phase_name(phase:Phase)->&'static str{match phase{Phase::Ready=>"ready",Phase::Running=>"running",Phase::PauseRequested=>"pause_requested",
    Phase::Paused=>"paused",Phase::StopRequested=>"stop_requested",Phase::Stopped=>"stopped",Phase::Finished=>"finished"}}
pub(super) fn busy(error:&anyhow::Error)->bool{
    error.chain().any(|e|e.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error()).is_some_and(|n|matches!(n,32|33)))
}
/// Read-only parent observation, never a processor or control writer token.
/// The existing control claim event, intent, independent witness and epoch
/// fence all must agree with the pre-release authenticated Ready state.
pub(super) struct DetachedClaimObservation {
    root:PathBuf,witness_root:PathBuf,lease:RootLease,witness_lease:RootLease,
    scope:ControlScope,previous_id:String,previous_digest:String,prior_sequence:u64,
    prior_state:State,expected_token:String,
}
impl DetachedClaimObservation{
    pub(super) fn from_ready(control:&Control<'_>,expected_token:String)->Result<Self>{
        let head=control.head()?;
        ensure!(head.state.phase==Phase::Ready&&opaque(&expected_token)&&expected_token.bytes().any(|b|b!=b'0'),"V4 detached claim preflight is not Ready");
        Ok(Self{root:control.root.clone(),witness_root:control.witness_root.clone(),
            lease:RootLease::open(&control.root)?,witness_lease:RootLease::open(&control.witness_root)?,
            scope:control.scope.clone(),previous_id:head.previous_id,previous_digest:head.previous_digest,
            prior_sequence:head.state.sequence,prior_state:head.state,expected_token})
    }
    pub(super) fn observe_claim(&self,key:&CatalogKey)->Result<Option<(u64,u64)>>{
        self.lease.verify()?;self.witness_lease.verify()?;
        let sequence=self.prior_sequence.checked_add(1).context("V4 claim sequence overflow")?;
        let event_path=self.root.join(event_name(sequence));
        let intent_path=self.root.join(intent_name(sequence));
        let witness_path=self.witness_root.join(witness_name(sequence));
        let fence_path=self.root.join(fence_name(Kind::Claim,self.prior_state.epoch).context("V4 claim epoch")?);
        for path in [&event_path,&intent_path,&witness_path,&fence_path]{
            match fs::symlink_metadata(path){
                Ok(_)=>{},
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),
                Err(e)=>return Err(e.into())
            }
        }
        let previous=if self.prior_sequence==0{self.root.join("control.sealed")}else{self.root.join(event_name(self.prior_sequence))};
        let (previous_blob,_)=Blob::open(previous,&self.lease,65536)?;
        ensure!(previous_blob.id==self.previous_id&&previous_blob.digest==self.previous_digest,"V4 prelaunch control history changed");
        let (event_blob,wire)=Blob::open(event_path,&self.lease,65536)?;
        let context=format!("{}/{}",self.scope.id,sequence);
        let event:ControlEvent=key.open(EVENT_DOMAIN,&context,&wire)?;
        ensure!(event.control==self.scope.id&&event.sequence==sequence&&event.previous_id==self.previous_id
            &&event.previous_digest==self.previous_digest&&matches!(event.kind,Kind::Claim)
            &&event.claim.as_deref()==Some(self.expected_token.as_str()),"V4 detached claim belongs to another launch or owner");
        let expected=EventIntent::of(&event,&wire);
        let (intent,intent_wire)=Blob::open(intent_path,&self.lease,65536)?;
        let (witness,witness_wire)=Blob::open(witness_path,&self.witness_lease,65536)?;
        let (fence,fence_wire)=Blob::open(fence_path,&self.lease,65536)?;
        ensure!(intent_wire==witness_wire&&intent_wire==fence_wire&&key.open::<EventIntent>(INTENT_DOMAIN,&context,&intent_wire)?==expected,
            "V4 detached independent claim witness/fence differs");
        let ids=[&previous_blob.id,&event_blob.id,&intent.id,&witness.id,&fence.id].into_iter().collect::<std::collections::BTreeSet<_>>();
        ensure!(ids.len()==5,"V4 detached claim artifacts alias");
        let next=self.prior_state.step(&event)?;
        ensure!(next.phase==Phase::Running&&next.sequence==sequence&&next.epoch==self.prior_state.epoch,"V4 detached claim transition invalid");
        for blob in [&previous_blob,&event_blob,&intent,&fence]{blob.check(&self.lease)?;}
        witness.check(&self.witness_lease)?;self.lease.verify()?;self.witness_lease.verify()?;
        Ok(Some((next.epoch,next.sequence)))
    }
}
pub(super) fn request_kind(action:&str)->Result<Kind>{match action{"pause"=>Ok(Kind::Pause),"wake"|"resume"=>Ok(Kind::Wake),"stop"=>Ok(Kind::Stop),
    _=>anyhow::bail!("V4 watch control action must be pause, wake/resume or stop")}}
pub(in super::super) fn cli_control_path(state:&Path)->Result<serde_json::Value>{
    let secret=master()?;let(owner,_,_)=open_owner(state,&secret)?;let path=fixed_path(&owner)?;
    let occupied=|p:&Path|->Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}};
    let occupied=occupied(&path)?||occupied(&owner.state.join(WATCH_ADMISSION))?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"fixed_profile_admission_path","control_path":path,
        "admission_occupied":occupied,"live_process_observed":false,"automatic_sync":false}))
}
pub(in super::super) fn cli_control_path_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    let secret=master()?;let(owner,_,_)=open_owner_registered(family.clone(),&secret)?;let path=fixed_path(&owner)?;
    let occupied=|p:&Path|->Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}};
    let occupied=occupied(&path)?||occupied(&owner.state.join(WATCH_ADMISSION))?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"fixed_profile_admission_path","control_path":path,
        "admission_occupied":occupied,"live_process_observed":false,"automatic_sync":false}))
}
pub(in super::super) fn cli_control_init(state:&Path,path:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute,"V4 watch control initialization requires explicit execute");
    let secret=master()?;let(owner,key,_)=open_owner(state,&secret)?;initialize(&owner,&key,path)?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"control_ready","request_recorded":false,
        "live_process_observed":false,"automatic_sync":false}))
}
pub(in super::super) fn cli_control_init_registered(family:ManagedFamilyLease,path:&Path,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute,"V4 watch control initialization requires explicit execute");
    let secret=master()?;let(owner,key,_)=open_owner_registered(family.clone(),&secret)?;initialize(&owner,&key,path)?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"control_ready","request_recorded":false,
        "live_process_observed":false,"automatic_sync":false}))
}
pub(in super::super) fn cli_control_request(state:&Path,path:&Path,action:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute,"V4 watch control request requires explicit execute");
    let kind=request_kind(action)?;let secret=master()?;
    // A current product poll can hold the authenticated profile exclusively.
    // Retry ONLY acquiring that owner before any request append; never replay
    // an attempted event. If still busy, no durable request is asserted.
    let start=std::time::Instant::now();
    let(owner,key,_)=loop{
        match open_owner(state,&secret){
            Ok(value)=>break value,
            Err(e) if busy(&e)&&start.elapsed()<std::time::Duration::from_secs(30)=>std::thread::sleep(std::time::Duration::from_millis(250)),
            Err(e)=>return Err(e.context("V4 watch control request not recorded; current owner unavailable")),
        }
    };
    let control=Control::open(&owner,&key,path)?;
    let result=control.request(kind)?;
    Ok(match result{
        AppendOutcome::DurablyRecorded(state)=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":format!("{action}_requested"),
            "phase":phase_name(state.phase),"sequence":state.sequence,"request_recorded":true,"scheduler_observed":false,
            "live_process_observed":false,"automatic_sync":false}),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"held_after_attempt",
            "request_recorded":false,"scheduler_observed":false,"live_process_observed":false,"automatic_sync":false}),
    })
}
pub(in super::super) fn cli_control_request_registered(family:ManagedFamilyLease,path:&Path,action:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute,"V4 watch control request requires explicit execute");
    let kind=request_kind(action)?;let secret=master()?;
    // A current product poll can hold the authenticated profile exclusively.
    // Retry ONLY acquiring that owner before any request append; never replay
    // an attempted event. If still busy, no durable request is asserted.
    let start=std::time::Instant::now();
    let(owner,key,_)=loop{
        match open_owner_registered(family.clone(),&secret){
            Ok(value)=>break value,
            Err(e) if busy(&e)&&start.elapsed()<std::time::Duration::from_secs(30)=>std::thread::sleep(std::time::Duration::from_millis(250)),
            Err(e)=>return Err(e.context("V4 watch control request not recorded; current owner unavailable")),
        }
    };
    let control=Control::open(&owner,&key,path)?;
    let result=control.request(kind)?;
    Ok(match result{
        AppendOutcome::DurablyRecorded(state)=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":format!("{action}_requested"),
            "phase":phase_name(state.phase),"sequence":state.sequence,"request_recorded":true,"scheduler_observed":false,
            "live_process_observed":false,"automatic_sync":false}),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"held_after_attempt",
            "request_recorded":false,"scheduler_observed":false,"live_process_observed":false,"automatic_sync":false}),
    })
}
pub(in super::super) fn cli_control_rearm_review(state:&Path,path:&Path)->Result<serde_json::Value>{
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;let proof=control.review_rearm_first(&codec,material.as_ref())?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_first_review_only","review":proof,
        "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}))
}
pub(in super::super) fn cli_control_rearm_review_registered(family:ManagedFamilyLease,path:&Path)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;let proof=control.review_rearm_first(&codec,material.as_ref())?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_first_review_only","review":proof,
        "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}))
}
pub(in super::super) fn cli_control_rearm_first(state:&Path,path:&Path,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&opaque(terminal)&&opaque(catalog)&&opaque(baseline),"V4 first rearm requires explicit reviewed digests and execute");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;
    let outcome=control.rearm_first(&codec,material.as_ref(),terminal,catalog,baseline)?;
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(state)=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_ready",
            "epoch":state.epoch,"phase":phase_name(state.phase),"sequence":state.sequence,"live_process_observed":false,
            "automatic_sync":false,"automatic_restart":false}),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"held_after_attempt",
            "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}),
    })
}
pub(in super::super) fn cli_control_rearm_first_registered(family:ManagedFamilyLease,path:&Path,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&opaque(terminal)&&opaque(catalog)&&opaque(baseline),"V4 first rearm requires explicit reviewed digests and execute");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;
    let outcome=control.rearm_first(&codec,material.as_ref(),terminal,catalog,baseline)?;
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(state)=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_ready",
            "epoch":state.epoch,"phase":phase_name(state.phase),"sequence":state.sequence,"live_process_observed":false,
            "automatic_sync":false,"automatic_restart":false}),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"held_after_attempt",
            "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}),
    })
}
pub(in super::super) fn cli_control_rearm_later_review(state:&Path,path:&Path,generation:u64)->Result<serde_json::Value>{
    ensure!(matches!(generation,2|3),"V4 later rearm review requires explicit generation2 or3");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 later rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;let proof=control.review_rearm_later(&codec,material.as_ref(),generation)?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_later_review_only","review":proof,
        "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}))
}
pub(in super::super) fn cli_control_rearm_later_review_registered(family:ManagedFamilyLease,path:&Path,generation:u64)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(matches!(generation,2|3),"V4 later rearm review requires explicit generation2 or3");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 later rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;let proof=control.review_rearm_later(&codec,material.as_ref(),generation)?;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_later_review_only","review":proof,
        "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}))
}
pub(in super::super) fn cli_control_rearm_later(state:&Path,path:&Path,generation:u64,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&matches!(generation,2|3)&&opaque(terminal)&&opaque(catalog)&&opaque(baseline),
        "V4 later rearm requires explicit generation and reviewed digests and execute");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 later rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;
    let outcome=control.rearm_later(&codec,material.as_ref(),generation,terminal,catalog,baseline)?;
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(state)=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_ready",
            "epoch":state.epoch,"phase":phase_name(state.phase),"sequence":state.sequence,"live_process_observed":false,
            "automatic_sync":false,"automatic_restart":false}),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"held_after_attempt",
            "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}),
    })
}
pub(in super::super) fn cli_control_rearm_later_registered(family:ManagedFamilyLease,path:&Path,generation:u64,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&matches!(generation,2|3)&&opaque(terminal)&&opaque(catalog)&&opaque(baseline),
        "V4 later rearm requires explicit generation and reviewed digests and execute");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 later rearm authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let control=Control::open(&owner,&key,path)?;
    let outcome=control.rearm_later(&codec,material.as_ref(),generation,terminal,catalog,baseline)?;
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(state)=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"rearm_ready",
            "epoch":state.epoch,"phase":phase_name(state.phase),"sequence":state.sequence,"live_process_observed":false,
            "automatic_sync":false,"automatic_restart":false}),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"held_after_attempt",
            "live_process_observed":false,"automatic_sync":false,"automatic_restart":false}),
    })
}
pub(in super::super) fn cli_control_status(state:&Path,path:&Path)->Result<serde_json::Value>{
    let secret=master()?;let(owner,key,_)=open_owner(state,&secret)?;let control=Control::open(&owner,&key,path)?;
    let current=control.head()?.state;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"retained_control_observed","phase":phase_name(current.phase),
        "sequence":current.sequence,"epoch":current.epoch,"scheduler_observed":matches!(current.phase,Phase::Paused|Phase::Stopped|Phase::Finished),
        "live_process_observed":false,"automatic_sync":false}))
}
pub(in super::super) fn cli_control_status_registered(family:ManagedFamilyLease,path:&Path)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    let secret=master()?;let(owner,key,_)=open_owner_registered(family.clone(),&secret)?;let control=Control::open(&owner,&key,path)?;
    let current=control.head()?.state;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"retained_control_observed","phase":phase_name(current.phase),
        "sequence":current.sequence,"epoch":current.epoch,"scheduler_observed":matches!(current.phase,Phase::Paused|Phase::Stopped|Phase::Finished),
        "live_process_observed":false,"automatic_sync":false}))
}
pub(in super::super) fn cli_watch_controlled(state:&Path,selected:&str,path:&Path,interval:u64,max_polls:u32,limit:u64,execute:bool)
    ->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&(2..=300).contains(&interval)&&(1..=MAX_POLLS).contains(&max_polls)&&
        (DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit),"V4 controlled watcher explicit scope/budget");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 controlled watcher authenticated profile")?;
    ensure!(p.selected==selected,"V4 controlled watcher path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;
    watch_controlled_loop(owner,key,codec,state,selected,path,content.as_ref(),interval,max_polls,limit,
        |_|{std::thread::sleep(std::time::Duration::from_secs(1));Ok(())})
}
pub(in super::super) fn cli_watch_controlled_registered(family:ManagedFamilyLease,selected:&str,path:&Path,interval:u64,max_polls:u32,limit:u64,execute:bool)
    ->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&path_allowed(selected)&&(2..=300).contains(&interval)&&(1..=MAX_POLLS).contains(&max_polls)&&
        (DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit),"V4 controlled watcher explicit scope/budget");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 controlled watcher authenticated profile")?;
    ensure!(p.selected==selected,"V4 controlled watcher path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;
    watch_controlled_loop(owner,key,codec,&state,selected,path,content.as_ref(),interval,max_polls,limit,
        |_|{std::thread::sleep(std::time::Duration::from_secs(1));Ok(())})
}
fn watch_controlled_loop(initial:Owner,key:CatalogKey,codec:LargeChunkManifestCodecV4,state:&Path,selected:&str,path:&Path,
    content:Option<&ContentSecret>,interval:u64,max_polls:u32,limit:u64,mut wait_tick:impl FnMut(u64)->Result<()>)->Result<serde_json::Value>{
    ensure!(path_allowed(selected)&&(2..=300).contains(&interval)&&(1..=MAX_POLLS).contains(&max_polls)&&
        (DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit),"V4 controlled watcher bounded scope");
    let(p,_)=initial.profile.as_ref().context("V4 controlled watcher authenticated owner")?;
    ensure!(p.selected==selected,"V4 controlled watcher exact selection");
    let material=content.map(ContentSecret::material).transpose()?;material_matches(p,material.as_ref())?;
    let pin=ProfilePin::current(&initial)?;let public=initial.public.clone();let public_digest=initial.public_blob.digest.clone();
    let control=Control::open(&initial,&key,path)?;
    let(claimed,token)=control.claim()?;
    let (token,mut last_sequence)=match(claimed,token){
        (AppendOutcome::DurablyRecorded(state),Some(token))=>(token,state.sequence),
        _=>return Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"control_claim_unknown","terminal_hold":true,
            "automatic_sync":false,"automatic_background":false,"watch_active":false,"control_terminal_observed":false,"events":[]})),
    };
    let family=initial.family.clone();drop(control);drop(initial);
    let mut events=Vec::<WatchEvent>::new();let mut ticks=0u64;let max_ticks=u64::from(max_polls)*interval+300;
    let mut remaining=0u64;let mut finished:Option<(&str,bool)>=None;let mut phase=Phase::Running;
    let mut terminal_observed=false;
    let (status,terminal_hold)=loop{
        let owner=match reopen_owner_pinned_with_family(state,&key,&public,&pin.public_id,&public_digest,family.clone()){
            Ok(value)=>value,
            Err(e) if busy(&e)&&ticks<max_ticks=>{ticks+=1;if wait_tick(ticks).is_err(){break ("control_wait_error_hold",true)}continue;},
            Err(e) if busy(&e)=>break ("control_busy_hold",true),
            Err(_)=>break ("profile_changed_or_unqualified_hold",true),
        };
        if ProfilePin::current(&owner).ok().as_ref()!=Some(&pin){break ("profile_changed_hold",true)}
        let material=content.map(ContentSecret::material).transpose()?;
        if owner.profile.as_ref().is_none_or(|(p,_)|material_matches(p,material.as_ref()).is_err()){break ("profile_changed_or_unqualified_hold",true)}
        let control=match Control::open(&owner,&key,path){Ok(value)=>value,Err(_)=>break ("control_history_unknown_hold",true)};
        let current=match control.head(){Ok(value)=>value.state,Err(_)=>break ("control_history_unknown_hold",true)};
        if token.control!=control.scope.id||current.epoch!=token.epoch||current.claim.as_deref()!=Some(token.id.as_str()){
            break ("control_claim_changed_hold",true)
        }
        phase=current.phase;
        if phase==Phase::StopRequested{
            match control.observe(&token,Kind::ObserveStop){
                Ok(AppendOutcome::DurablyRecorded(next))=>{phase=next.phase;terminal_observed=true;
                    break finished.unwrap_or(("stop_observed",false))},
                _=>break ("control_stop_observation_unknown_hold",true),
            }
        }
        if phase==Phase::PauseRequested{
            match control.observe(&token,Kind::ObservePause){
                Ok(AppendOutcome::DurablyRecorded(next))=>{phase=next.phase;last_sequence=next.sequence;remaining=0;},
                _=>break ("control_pause_observation_unknown_hold",true),
            }
        }else if phase==Phase::Running&&current.sequence!=last_sequence{
            // The only forward Running transition of this same claim is an
            // explicit wake. It may accelerate the next poll but never replay it.
            last_sequence=current.sequence;remaining=0;
        }
        if !matches!(phase,Phase::Running|Phase::Paused){break ("control_terminal_or_unqualified_hold",true)}
        if finished.is_none()&&ticks>=max_ticks{finished=Some(("control_wait_budget_hold",true));}
        if let Some(reason)=finished{
            match control.observe(&token,Kind::Finish){
                Ok(AppendOutcome::DurablyRecorded(next))=>{phase=next.phase;terminal_observed=true;break reason},
                _=>break ("control_finish_observation_unknown_hold",true),
            }
        }
        if phase==Phase::Running&&remaining==0{
            // Drop the short control lock before real sync. An explicit stop
            // request is never reported observed until the NEXT safe boundary;
            // no cancellation/rollback of an in-flight durable transaction.
            drop(control);
            let poll=events.len() as u32+1;
            let observed=match poll_owned(&owner,&key,&codec,selected,material.as_ref(),poll,limit,Some(&token)){
                Ok(value)=>value,Err(_)=>event(poll,PollStatus::UnknownRetainedHold,None),
            };
            let terminal=observed.status.terminal();events.push(observed);
            if terminal{finished=Some(("selected_poll_hold",true));}
            else if events.len()==max_polls as usize{finished=Some(("poll_budget_complete",false));}
            remaining=interval;drop(owner);continue;
        }
        drop(control);drop(owner);
        // No exclusive profile/control file is held during the bounded wait;
        // an independently authenticated request can acquire it here.
        ticks+=1;if wait_tick(ticks).is_err(){break ("control_wait_error_hold",true)}
        if phase==Phase::Running{remaining=remaining.saturating_sub(1);}
    };
    let generation=events.last().and_then(|e|e.generation);
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":status,"terminal_hold":terminal_hold,"generation":generation,
        "automatic_watch_requested":true,"automatic_sync":events.iter().any(|e|!e.status.terminal()),"automatic_background":false,
        "watch_active":false,"generation_limit":limit,"interval_seconds":interval,"max_polls":max_polls,"polls":events.len(),
        "events":events,"control_phase":phase_name(phase),"control_terminal_observed":terminal_observed,
        "wait_ticks":ticks,"explorer_badge_published":false}))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn managed_streaming_v4_watch_control_durable_request_observation_no_restart()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("wc-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");
        for p in [&w,&s]{security::create_private(p)?;}
        let source=w.join("a.bin");let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&source)?;
        file.write_all(b"watch-control fixture only")?;file.sync_all()?;drop(file);
        let secret="synthetic-v4-watch-control";init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,_)=open_owner(&s,secret)?;let control=fixed_path(&owner)?;
        assert!(initialize(&owner,&key,&w.join("illegal-control")).is_err());
        assert!(initialize(&owner,&key,&owned.join("alternate-control")).is_err());
        initialize(&owner,&key,&control)?;assert!(initialize(&owner,&key,&control).is_err());
        let parked_control=owned.join("fixture-control-root-away");fs::rename(&control,&parked_control)?;
        assert!(ensure_uncontrolled_mutation(&owner).is_err());
        assert!(Control::open(&owner,&key,&control).is_err());fs::rename(&parked_control,&control)?;
        let marker=s.join(WATCH_ADMISSION);let parked_marker=owned.join("fixture-admission-marker-away");
        fs::rename(&marker,&parked_marker)?;
        assert!(ensure_uncontrolled_mutation(&owner).is_err());assert!(Control::open(&owner,&key,&control).is_err());
        fs::rename(&parked_marker,&marker)?;
        let claimant=Control::open(&owner,&key,&control)?;
        assert_eq!(claimant.head()?.state.phase,Phase::Ready);
        let(result,token)=claimant.claim()?;assert!(matches!(result,AppendOutcome::DurablyRecorded(State{phase:Phase::Running,..})));
        let token=token.context("fixture live claim")?;drop(claimant);
        let requester=Control::open(&owner,&key,&control)?;
        assert!(requester.claim().is_err());
        assert!(matches!(requester.request(Kind::Pause)?,AppendOutcome::DurablyRecorded(State{phase:Phase::PauseRequested,..})));
        drop(requester);
        // The independent witness survives removal of both visible tail
        // records of a Pause. Never reinterpret it as Running.
        let pause_event=control.join(event_name(2));let pause_intent=control.join(intent_name(2));
        let parked_pause=owned.join("fixture-pause-event");let parked_pause_intent=owned.join("fixture-pause-intent");
        fs::rename(&pause_event,&parked_pause)?;fs::rename(&pause_intent,&parked_pause_intent)?;
        assert!(Control::open(&owner,&key,&control).is_err());
        fs::rename(&parked_pause,&pause_event)?;fs::rename(&parked_pause_intent,&pause_intent)?;
        let live=Control::open(&owner,&key,&control)?;
        assert!(matches!(live.observe(&token,Kind::ObservePause)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Paused,..})));drop(live);
        let requester=Control::open(&owner,&key,&control)?;
        assert!(matches!(requester.request(Kind::Wake)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Running,..})));
        assert!(matches!(requester.request(Kind::Stop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::StopRequested,..})));
        assert!(requester.request(Kind::Wake).is_err());assert!(requester.claim().is_err());drop(requester);
        let live=Control::open(&owner,&key,&control)?;
        assert!(matches!(live.observe(&token,Kind::ObserveStop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Stopped,..})));
        assert!(live.observe(&token,Kind::ObserveStop).is_err());drop(live);drop(owner);drop(key);
        let(owner,key,_)=open_owner(&s,secret)?;let live=Control::open(&owner,&key,&control)?;
        assert_eq!(live.head()?.state.phase,Phase::Stopped);assert!(live.claim().is_err());assert!(live.request(Kind::Wake).is_err());
        drop(live);drop(owner);drop(key);
        // A lost tail event OR both tail records after claim/stop cannot
        // reinterpret the retained sticky fence as a prior running phase.
        let event=control.join(event_name(6));let intent=control.join(intent_name(6));
        let parked_event=owned.join("fixture-stop-observation-event");let parked_intent=owned.join("fixture-stop-observation-intent");
        fs::rename(&event,&parked_event)?;
        let(owner,key,_)=open_owner(&s,secret)?;assert!(Control::open(&owner,&key,&control).is_err());drop(owner);drop(key);
        fs::rename(&parked_event,&event)?;
        // Remove both StopRequested and StopObserved pairs from the visible
        // census while their fixed stop fence remains; no Running fallback.
        let stop_event=control.join(event_name(5));let stop_intent=control.join(intent_name(5));
        let parked_stop=owned.join("fixture-stop-event");let parked_stop_intent=owned.join("fixture-stop-intent");
        for (from,to) in [(&event,&parked_event),(&intent,&parked_intent),(&stop_event,&parked_stop),(&stop_intent,&parked_stop_intent)]{fs::rename(from,to)?;}
        let(owner,key,_)=open_owner(&s,secret)?;assert!(Control::open(&owner,&key,&control).is_err());drop(owner);drop(key);
        for (from,to) in [(&parked_event,&event),(&parked_intent,&intent),(&parked_stop,&stop_event),(&parked_stop_intent,&stop_intent)]{fs::rename(from,to)?;}
        // Intent and fixed fence with equal authenticated bytes must still be
        // independent physical files, not aliases of one mutable witness.
        let claim_intent=control.join(intent_name(1));let claim_fence=control.join("claim-fence.sealed");
        let parked=owned.join("fixture-original-claim-fence");fs::rename(&claim_fence,&parked)?;
        fs::hard_link(&claim_intent,&claim_fence)?;
        let(owner,key,_)=open_owner(&s,secret)?;assert!(Control::open(&owner,&key,&control).is_err());drop(owner);drop(key);
        fs::remove_file(&claim_fence)?;fs::rename(&parked,&claim_fence)?;
        // Same physical event modified: no fallback to a prior Running state.
        let event=control.join(event_name(6));let original=fs::read(&event)?;let event_id=security::identity(&event,false)?;
        let mut file=fs::OpenOptions::new().write(true).open(&event)?;file.write_all(&[original[0]^1])?;file.sync_all()?;drop(file);
        assert_eq!(security::identity(&event,false)?,event_id);
        let(owner,key,_)=open_owner(&s,secret)?;assert!(Control::open(&owner,&key,&control).is_err());
        drop(owner);drop(key);
        let mut file=fs::OpenOptions::new().write(true).open(&event)?;file.write_all(&[original[0]])?;file.sync_all()?;drop(file);
        assert_eq!(fs::read(&event)?,original);
        let(owner,key,_)=open_owner(&s,secret)?;assert_eq!(Control::open(&owner,&key,&control)?.head()?.state.phase,Phase::Stopped);
        exact_names(&r.join(DIRS[1]),&[])?;exact_names(&s.join(JOURNAL),&[])?;assert_eq!(fs::read(&source)?,b"watch-control fixture only");
        root.verify()?;Ok(())
    }
    #[test]
    fn managed_streaming_v4_watch_control_event_budget_and_no_terminal_resume()->Result<()>{
        let id="1".repeat(64);let claim=Some("2".repeat(64));
        let event=|n,kind,claim|ControlEvent{schema:1,control:id.clone(),sequence:n,previous_id:String::new(),previous_digest:String::new(),claim,kind,rearm:None,reconcile:None};
        let mut state=State::initial().step(&event(1,Kind::Claim,claim.clone()))?;
        for n in 2..=CAP-2{state=state.step(&event(n,Kind::Wake,claim.clone()))?;}
        assert!(state.step(&event(CAP-1,Kind::Wake,claim.clone())).is_err());
        let state=state.step(&event(CAP-1,Kind::Stop,claim.clone()))?;
        assert!(state.step(&event(CAP,Kind::Wake,claim.clone())).is_err());
        let state=state.step(&event(CAP,Kind::ObserveStop,claim.clone()))?;
        assert_eq!(state.phase,Phase::Stopped);assert!(state.step(&event(CAP+1,Kind::Claim,claim)).is_err());Ok(())
    }

    #[test]
    fn managed_streaming_v4_watch_controlled_real_poll_pause_wake_stop_no_restart()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("wa-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let out=owned.join("o");
        for p in [&w,&s,&out]{security::create_private(p)?;}
        let source=w.join("a.bin");let mut bytes=vec![0x31u8;4*1024*1024+9];
        let mut file=security::open_move_locked(&source,true)?;file.write_all(&bytes)?;file.sync_all()?;drop(file);
        let source_id=security::identity(&source,false)?;let secret="synthetic-v4-controlled-watch-real";
        init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let c=fixed_path(&owner)?;initialize(&owner,&key,&c)?;
        let mut waits=Vec::new();
        let result=watch_controlled_loop(owner,key,codec,&s,"a.bin",&c,None,2,5,3,|tick|{
            waits.push(tick);
            let(owner,key,codec)=open_owner(&s,secret)?;let ctl=Control::open(&owner,&key,&c)?;
            match tick{
                1=>{
                    exact_names(&r.join(DIRS[1]),&["generation-00000000000000000001"])?;
                    assert!(matches!(ctl.request(Kind::Pause)?,AppendOutcome::DurablyRecorded(State{phase:Phase::PauseRequested,..})));
                }
                2=>{
                    assert_eq!(ctl.head()?.state.phase,Phase::Paused);
                    exact_names(&r.join(DIRS[1]),&["generation-00000000000000000001"])?;
                    let mut f=fs::OpenOptions::new().write(true).open(&source)?;f.write_all(&[0x52])?;f.sync_all()?;drop(f);bytes[0]=0x52;
                    assert_eq!(security::identity(&source,false)?,source_id);
                    // One fixed profile admission prevents alternate root,
                    // manual update and legacy watcher bypass while paused.
                    assert!(initialize(&owner,&key,&owned.join("competing-control")).is_err());
                    assert!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,0).is_err());
                    exact_names(&r.join(DIRS[1]),&["generation-00000000000000000001"])?;
                    drop(ctl);drop(owner);drop(key);drop(codec);
                    let legacy=watch_owned(&s,"a.bin",secret,None,2,1,None,|_|anyhow::bail!("legacy must not wait"))?;
                    assert_eq!(legacy["status"],"unknown_retained_hold");assert_eq!(legacy["automatic_sync"],false);
                    exact_names(&r.join(DIRS[1]),&["generation-00000000000000000001"])?;
                    let(owner,key,_)=open_owner(&s,secret)?;let ctl=Control::open(&owner,&key,&c)?;
                    assert_eq!(ctl.head()?.state.phase,Phase::Paused);
                    assert!(matches!(ctl.request(Kind::Wake)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Running,..})));
                }
                3=>{
                    exact_names(&r.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"])?;
                    assert!(matches!(ctl.request(Kind::Stop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::StopRequested,..})));
                }
                _=>anyhow::bail!("unexpected fixture control wait"),
            }Ok(())
        })?;
        assert_eq!(waits,vec![1,2,3]);assert_eq!(result["status"],"stop_observed");assert_eq!(result["terminal_hold"],false);
        assert_eq!(result["control_phase"],"stopped");assert_eq!(result["control_terminal_observed"],true);
        assert_eq!(result["polls"],2);assert_eq!(result["generation"],2);assert_eq!(result["automatic_sync"],true);
        assert_eq!(result["events"][0]["status"],"committed_first");assert_eq!(result["events"][1]["status"],"committed_second");
        assert_eq!(result["watch_active"],false);assert_eq!(result["explorer_badge_published"],false);
        assert!(absent(&gen(&r.join(DIRS[1]),3)).is_ok());
        let(owner,key,codec)=open_owner(&s,secret)?;let ctl=Control::open(&owner,&key,&c)?;
        assert_eq!(ctl.head()?.state.phase,Phase::Stopped);drop(ctl);
        assert!(sync_third_owned(&owner,&key,&codec,"a.bin",2,None,0).is_err());
        assert!(initialize(&owner,&key,&owned.join("competing-after-stop")).is_err());
        assert!(watch_controlled_loop(owner,key,codec,&s,"a.bin",&c,None,2,5,3,|_|anyhow::bail!("must not start again")).is_err());
        fs::remove_file(&source)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let output=out.join("latest.bin");
        assert_eq!(read_next_owned(&owner,&key,&codec,"a.bin",&output,None)?["generation"],2);
        assert_eq!(fs::read(&output)?,bytes);root.verify()?;Ok(())
    }

    #[test]
    fn managed_streaming_v4_controlled_paused_rename_holds_and_cold_output_disjoint()->Result<()>{
        fn snapshot(root:&Path)->Result<std::collections::BTreeMap<PathBuf,String>>{
            fn walk(root:&Path,p:&Path,out:&mut std::collections::BTreeMap<PathBuf,String>)->Result<()>{
                for entry in fs::read_dir(p)?{let entry=entry?;let path=entry.path();let kind=entry.file_type()?;
                    ensure!(!kind.is_symlink(),"fixture ordinary retained repository");
                    let rel=path.strip_prefix(root)?.to_owned();
                    if kind.is_dir(){out.insert(rel,"directory".into());walk(root,&path,out)?;}
                    else{ensure!(kind.is_file(),"fixture ordinary file");out.insert(rel,hash(&fs::read(&path)?));}
                }Ok(())
            }
            let mut out=std::collections::BTreeMap::new();walk(root,root,&mut out)?;Ok(out)
        }
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("wr-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let out=owned.join("o");
        for p in [&w,&s,&out]{security::create_private(p)?;}
        let source=w.join("a.bin");let renamed=w.join("renamed.bin");let bytes=vec![0x47u8;4*1024*1024+13];
        let mut file=security::open_move_locked(&source,true)?;
        file.write_all(&bytes)?;file.sync_all()?;drop(file);
        let original_id=security::identity(&source,false)?;let secret="synthetic-v4-paused-rename";
        init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let control_path=fixed_path(&owner)?;initialize(&owner,&key,&control_path)?;
        let mut before=None;let mut waits=Vec::new();
        let result=watch_controlled_loop(owner,key,codec,&s,"a.bin",&control_path,None,2,4,3,|tick|{
            waits.push(tick);let(owner,key,_)=open_owner(&s,secret)?;let control=Control::open(&owner,&key,&control_path)?;
            match tick{
                1=>{
                    exact_names(&r.join(DIRS[1]),&["generation-00000000000000000001"])?;
                    before=Some(snapshot(&r)?);
                    assert!(matches!(control.request(Kind::Pause)?,AppendOutcome::DurablyRecorded(State{phase:Phase::PauseRequested,..})));
                }
                2=>{
                    assert_eq!(control.head()?.state.phase,Phase::Paused);
                    fs::rename(&source,&renamed)?;assert!(absent(&source).is_ok());
                    assert_eq!(security::identity(&renamed,false)?,original_id);assert_eq!(fs::read(&renamed)?,bytes);
                    assert!(matches!(control.request(Kind::Wake)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Running,..})));
                }
                _=>anyhow::bail!("unexpected rename fixture wait"),
            }Ok(())
        })?;
        assert_eq!(waits,vec![1,2]);assert_eq!(result["status"],"selected_poll_hold");assert_eq!(result["terminal_hold"],true);
        assert_eq!(result["control_phase"],"finished");assert_eq!(result["control_terminal_observed"],true);
        assert_eq!(result["events"][0]["status"],"committed_first");assert_eq!(result["events"][1]["status"],"source_missing_hold");
        assert_eq!(snapshot(&r)?,before.context("captured first generation")?);
        assert_eq!(fs::read(&renamed)?,bytes);
        let(owner,key,codec)=open_owner(&s,secret)?;
        let overlap_parent=owned.join("bad-root-cold.bin");
        assert!(read_owned(&owner,&key,&codec,"a.bin",&overlap_parent,None).is_err());assert!(absent(&overlap_parent).is_ok());
        let overlap_control=control_path.join("inside-control.bin");
        assert!(read_owned(&owner,&key,&codec,"a.bin",&overlap_control,None).is_err());assert!(absent(&overlap_control).is_ok());
        let good=out.join("disjoint-cold.bin");
        assert_eq!(read_owned(&owner,&key,&codec,"a.bin",&good,None)?["generation"],1);
        assert_eq!(fs::read(&good)?,bytes);root.verify()?;Ok(())
    }

    #[test]
    fn managed_streaming_v4_control_explicit_rearm_retains_old_epoch_and_actual_history()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("we-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
        for dir in [&w,&s,&o]{security::create_private(dir)?;}
        let source=w.join("a.bin");let mut expected=vec![0x39u8;4*1024*1024+7];
        let mut file=security::open_move_locked(&source,true)?;file.write_all(&expected)?;file.sync_all()?;drop(file);
        let source_id=security::identity(&source,false)?;let secret="synthetic-v4-explicit-rearm";
        init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let path=fixed_path(&owner)?;initialize(&owner,&key,&path)?;
        let control=Control::open(&owner,&key,&path)?;let(_,old_token)=control.claim()?;let old_token=old_token.context("fixture old claim")?;
        drop(control);let first=poll_owned(&owner,&key,&codec,"a.bin",None,1,3,Some(&old_token))?;
        assert_eq!(first.status,PollStatus::CommittedFirst);
        let control=Control::open(&owner,&key,&path)?;
        assert!(control.review_rearm_first(&codec,None).is_err());
        control.request(Kind::Stop)?;assert!(control.review_rearm_first(&codec,None).is_err());
        assert!(matches!(control.observe(&old_token,Kind::ObserveStop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Stopped,epoch:1,..})));
        let review=control.review_rearm_first(&codec,None)?;
        assert_eq!(review.previous_epoch,1);assert_eq!(review.next_epoch,2);assert_eq!(review.data_generation,1);
        assert_eq!(review.source_id,source_id);assert_eq!(review.source_digest,hash(&expected));
        assert!(control.rearm_first(&codec,None,&"a".repeat(64),&review.catalog_digest,&review.baseline_digest).is_err());
        let head=control.head()?;assert_eq!(head.state.phase,Phase::Stopped);assert_eq!(head.state.sequence,3);drop(head);drop(control);
        let snapshot=|dir:&Path|->Result<std::collections::BTreeMap<PathBuf,String>>{
            let mut out=std::collections::BTreeMap::new();
            for entry in fs::read_dir(dir)?{let entry=entry?;let path=entry.path();
                if entry.file_type()?.is_file(){out.insert(path.clone(),hash(&fs::read(&path)?));}
                else if entry.file_type()?.is_dir(){for child in fs::read_dir(&path)?{let child=child?;let q=child.path();
                    if child.file_type()?.is_file(){out.insert(q.clone(),hash(&fs::read(&q)?));}}}
            }Ok(out)
        };
        let old_records=snapshot(&path)?;let old_head=fs::read(gen(&r.join(DIRS[1]),1))?;
        let old_base=fs::read(s.join(JOURNAL).join("baseline.v4"))?;
        let unknown=s.join(JOURNAL).join("next");let parked=owned.join("fixture-unknown-next");
        security::create_private(&unknown)?;
        let control=Control::open(&owner,&key,&path)?;
        assert!(control.rearm_first(&codec,None,&review.terminal_event_digest,&review.catalog_digest,&review.baseline_digest).is_err());
        drop(control);assert_eq!(snapshot(&path)?,old_records);fs::rename(&unknown,&parked)?;
        let control=Control::open(&owner,&key,&path)?;
        assert!(matches!(control.rearm_first(&codec,None,&review.terminal_event_digest,&review.catalog_digest,&review.baseline_digest)?,
            AppendOutcome::DurablyRecorded(State{phase:Phase::Ready,epoch:2,..})));
        drop(control);
        let new_records=snapshot(&path)?;for(p,h)in &old_records{assert_eq!(new_records.get(p),Some(h));}
        assert_eq!(fs::read(gen(&r.join(DIRS[1]),1))?,old_head);assert_eq!(fs::read(s.join(JOURNAL).join("baseline.v4"))?,old_base);
        assert!(absent(&gen(&r.join(DIRS[1]),2)).is_ok());
        let event=path.join(event_name(4));let intent=path.join(intent_name(4));
        let e=owned.join("fixture-rearm-event-away");let i=owned.join("fixture-rearm-intent-away");
        fs::rename(&event,&e)?;fs::rename(&intent,&i)?;
        assert!(Control::open(&owner,&key,&path).is_err());
        fs::rename(&e,&event)?;fs::rename(&i,&intent)?;assert_eq!(snapshot(&path)?,new_records);
        let control=Control::open(&owner,&key,&path)?;
        assert_eq!(control.head()?.state.epoch,2);assert!(control.review_rearm_first(&codec,None).is_err());
        let(_,token)=control.claim()?;let token=token.context("fixture second live claim")?;drop(control);
        assert!(ensure_controlled_mutation(&owner,&key,&old_token).is_err());
        let mut file=fs::OpenOptions::new().write(true).open(&source)?;file.write_all(&[0x58])?;file.sync_all()?;drop(file);expected[0]=0x58;
        assert_eq!(security::identity(&source,false)?,source_id);
        let second=poll_owned(&owner,&key,&codec,"a.bin",None,1,3,Some(&token))?;
        assert_eq!(second.status,PollStatus::CommittedSecond);
        let control=Control::open(&owner,&key,&path)?;control.request(Kind::Stop)?;
        assert!(control.observe(&old_token,Kind::ObserveStop).is_err());
        assert!(matches!(control.observe(&token,Kind::ObserveStop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Stopped,epoch:2,..})));
        assert!(control.review_rearm_first(&codec,None).is_err());drop(control);
        for(p,h)in &old_records{assert_eq!(hash(&fs::read(p)?),*h);}
        assert!(sync_third_owned(&owner,&key,&codec,"a.bin",2,None,0).is_err());
        fs::remove_file(&source)?;let output=o.join("latest.bin");
        assert_eq!(read_next_owned(&owner,&key,&codec,"a.bin",&output,None)?["generation"],2);
        assert_eq!(fs::read(&output)?,expected);root.verify()?;Ok(())
    }

    #[test]
    fn source_saved_or_held_by_another_program_waits_for_the_next_poll()->Result<()>{
        use std::os::windows::fs::OpenOptionsExt;
        let commit=||Ok(event(1,PollStatus::CommittedSecond,Some(2)));
        // Saved again right after the commit: the commit stands.
        assert_eq!(settle(1,1,commit(),false,true)?.status,PollStatus::CommittedSecond);
        assert_eq!(settle(1,1,Ok(event(1,PollStatus::NoChange,Some(1))),false,true)?.status,PollStatus::SourceWaiting);
        assert_eq!(settle(1,1,Err(anyhow::anyhow!("source changed")),false,true)?.status,PollStatus::SourceWaiting);
        // Any other uncertain attempt or failed check still stops.
        assert_eq!(settle(1,1,Ok(event(1,PollStatus::UnknownRetainedHold,None)),true,false)?.status,PollStatus::UnknownRetainedHold);
        assert_eq!(settle(1,1,commit(),false,false)?.status,PollStatus::UnknownRetainedHold);
        assert!(settle(1,1,Err(anyhow::anyhow!("other")),false,false).is_err());

        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?.join("p");security::create_private(&base)?;
        let(w,s,r)=(base.join("w"),base.join("s"),base.join("r"));
        for d in [&w,&s]{security::create_private(d)?;}
        let source=w.join("a.bin");let mut file=security::open_move_locked(&source,true)?;file.write_all(&[7;9000])?;file.sync_all()?;drop(file);
        let secret="synthetic-v4-busy-source";init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let path=fixed_path(&owner)?;initialize(&owner,&key,&path)?;
        let control=Control::open(&owner,&key,&path)?;let(_,token)=control.claim()?;let token=token.context("busy fixture claim")?;drop(control);
        let holder=fs::OpenOptions::new().read(true).write(true).share_mode(0).open(&source)?;
        assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,1,3,Some(&token))?.status,PollStatus::SourceWaiting);
        drop(holder);
        assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,2,3,Some(&token))?.status,PollStatus::CommittedFirst);
        Ok(())
    }
    #[test]
    fn a_foreign_hard_link_lets_the_worker_wait_without_writing()->Result<()>{
        fn files(dir:&Path,out:&mut std::collections::BTreeMap<PathBuf,Vec<u8>>)->Result<()>{
            for e in fs::read_dir(dir)?{let p=e?.path();if p.is_dir(){files(&p,out)?;}else{let b=fs::read(&p)?;out.insert(p,b);}}Ok(())
        }
        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?.join("p");security::create_private(&base)?;
        let(w,s,r)=(base.join("w"),base.join("s"),base.join("r"));
        for d in [&w,&s]{security::create_private(d)?;}
        let source=w.join("a.bin");let mut file=security::open_move_locked(&source,true)?;file.write_all(&[7;9000])?;file.sync_all()?;drop(file);
        let secret="synthetic-v4-linked-source";init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let path=fixed_path(&owner)?;initialize(&owner,&key,&path)?;
        let control=Control::open(&owner,&key,&path)?;let(_,token)=control.claim()?;let token=token.context("linked fixture claim")?;drop(control);
        let other=base.join("other-name.bin");fs::hard_link(&source,&other)?;
        let inventory=||->Result<_>{let mut out=std::collections::BTreeMap::new();files(&r,&mut out)?;
            let journal=s.join(JOURNAL);if journal.exists(){files(&journal,&mut out)?;}Ok(out)};
        let before=inventory()?;ensure!(!before.is_empty(),"nothing to compare");
        for poll in 1..=2{
            assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,poll,3,Some(&token))?.status,PollStatus::SourceWaiting);
            assert!(inventory()?==before,"a waiting poll wrote to the repository or the journal");
        }
        fs::remove_file(&other)?;
        assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,3,3,Some(&token))?.status,PollStatus::CommittedFirst);
        Ok(())
    }
    fn rearm_later_fixture(generation:u64)->Result<()>{
        fn snapshot(root:&Path)->Result<std::collections::BTreeMap<PathBuf,String>>{
            fn walk(p:&Path,out:&mut std::collections::BTreeMap<PathBuf,String>)->Result<()>{
                for e in fs::read_dir(p)?{let e=e?;let p=e.path();let kind=e.file_type()?;
                    ensure!(!kind.is_symlink(),"fixture ordinary data history");
                    if kind.is_dir(){walk(&p,out)?;}else{ensure!(kind.is_file(),"fixture ordinary retained data");out.insert(p.clone(),hash(&fs::read(&p)?));}
                }Ok(())
            }
            let mut out=std::collections::BTreeMap::new();walk(root,&mut out)?;Ok(out)
        }
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("wl-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
        for dir in [&w,&s,&o]{security::create_private(dir)?;}
        let source=w.join("a.bin");let mut bytes=vec![0x41u8;4*1024*1024+5];
        let mut file=security::open_move_locked(&source,true)?;file.write_all(&bytes)?;file.sync_all()?;drop(file);
        let id=security::identity(&source,false)?;let secret="synthetic-v4-explicit-later-rearm";
        let change=|value:u8|->Result<()>{
            let mut file=fs::OpenOptions::new().write(true).open(&source)?;file.write_all(&[value])?;file.sync_all()?;drop(file);
            ensure!(security::identity(&source,false)?==id,"fixture original FileID changed");Ok(())
        };
        init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None)?;
        let(owner,key,codec)=open_owner(&s,secret)?;let path=fixed_path(&owner)?;initialize(&owner,&key,&path)?;
        let control=Control::open(&owner,&key,&path)?;let(_,old)=control.claim()?;let old=old.context("fixture first epoch claim")?;drop(control);
        assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,1,3,Some(&old))?.status,PollStatus::CommittedFirst);
        change(0x52)?;bytes[0]=0x52;
        assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,2,3,Some(&old))?.status,PollStatus::CommittedSecond);
        if generation==3{change(0x63)?;bytes[0]=0x63;
            assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,3,3,Some(&old))?.status,PollStatus::CommittedThird);}
        let control=Control::open(&owner,&key,&path)?;control.request(Kind::Stop)?;
        assert!(control.review_rearm_later(&codec,None,generation).is_err());
        assert!(matches!(control.observe(&old,Kind::ObserveStop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Stopped,epoch:1,..})));
        let review=control.review_rearm_later(&codec,None,generation)?;
        assert_eq!(review.data_generation,generation);assert_eq!(review.source_id,id);assert_eq!(review.source_digest,hash(&bytes));
        assert!(control.review_rearm_later(&codec,None,if generation==2{3}else{2}).is_err());
        assert!(control.review_rearm_first(&codec,None).is_err());assert!(control.review_rearm_later(&codec,None,4).is_err());
        change(0x77)?;assert!(control.review_rearm_later(&codec,None,generation).is_err());change(bytes[0])?;
        assert_eq!(control.head()?.state.sequence,3);drop(control);
        let old_records=snapshot(&path)?;let old_repo=snapshot(&r)?;
        let control=Control::open(&owner,&key,&path)?;
        assert!(control.rearm_later(&codec,None,generation,&review.terminal_event_digest,&"a".repeat(64),&review.baseline_digest).is_err());
        assert!(matches!(control.rearm_later(&codec,None,generation,&review.terminal_event_digest,&review.catalog_digest,&review.baseline_digest)?,
            AppendOutcome::DurablyRecorded(State{phase:Phase::Ready,epoch:2,..})));
        drop(control);assert_eq!(snapshot(&r)?,old_repo);
        let new_records=snapshot(&path)?;for(p,h)in &old_records{assert_eq!(new_records.get(p),Some(h));}
        let control=Control::open(&owner,&key,&path)?;let(_,token)=control.claim()?;let token=token.context("fixture second epoch claim")?;drop(control);
        assert!(ensure_controlled_mutation(&owner,&key,&old).is_err());
        if generation==2{
            change(0x74)?;bytes[0]=0x74;
            assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,1,3,Some(&token))?.status,PollStatus::CommittedThird);
        }else{
            assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,1,3,Some(&token))?.status,PollStatus::NoChange);
            change(0x85)?;
            assert_eq!(poll_owned(&owner,&key,&codec,"a.bin",None,2,3,Some(&token))?.status,PollStatus::GenerationLimitHold);
        }
        assert!(absent(&gen(&r.join(DIRS[1]),4)).is_ok());
        let control=Control::open(&owner,&key,&path)?;control.request(Kind::Stop)?;
        assert!(control.observe(&old,Kind::ObserveStop).is_err());
        assert!(matches!(control.observe(&token,Kind::ObserveStop)?,AppendOutcome::DurablyRecorded(State{phase:Phase::Stopped,epoch:2,..})));
        assert!(control.review_rearm_later(&codec,None,3).is_err());drop(control);
        let after_repo=snapshot(&r)?;for(p,h)in &old_repo{assert_eq!(after_repo.get(p),Some(h));}
        for(p,h)in &old_records{assert_eq!(hash(&fs::read(p)?),*h);}
        fs::remove_file(&source)?;let output=o.join("latest-third.bin");
        assert_eq!(read_third_owned(&owner,&key,&codec,"a.bin",&output,None)?["generation"],3);
        assert_eq!(fs::read(&output)?,bytes);root.verify()?;Ok(())
    }
    #[test] fn managed_streaming_v4_control_rearm_second_actual_third_and_retained_history()->Result<()>{rearm_later_fixture(2)}
    #[test] fn managed_streaming_v4_control_rearm_third_actual_noop_and_limit()->Result<()>{rearm_later_fixture(3)}
}
