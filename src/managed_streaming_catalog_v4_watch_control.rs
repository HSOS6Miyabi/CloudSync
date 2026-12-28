//! Explicit one-run marker4 watch control. Separate private sibling root and
//! append-only sealed records. This is not a Windows service, scheduler,
//! registered CF authority, or cancellation of an in-flight write. Stop/pause
//! requests become observed only at the next safe poll boundary.
use super::*;
const DOMAIN:&str="catalog-v4-watch-control-v1";
const ADMISSION_DOMAIN:&str="catalog-v4-watch-profile-admission-v1";
const EVENT_DOMAIN:&str="catalog-v4-watch-control-event-v1";
const INTENT_DOMAIN:&str="catalog-v4-watch-control-intent-v1";
const LOCK:&[u8]=b"V4-watch-control-lock";
const CAP:u64=64;
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ControlScope{schema:u32,id:String,root_id:String,lock_id:String,witness_dir_id:String,admission_file_id:String,admission_digest:String,profile_id:String,profile_digest:String,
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
enum Kind{Claim,Pause,ObservePause,Wake,Stop,ObserveStop,Finish}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum Phase{Ready,Running,PauseRequested,Paused,StopRequested,Stopped,Finished}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct ControlEvent{schema:u32,control:String,sequence:u64,previous_id:String,previous_digest:String,claim:Option<String>,kind:Kind}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
struct EventIntent{schema:u32,control:String,sequence:u64,kind:Kind,previous_id:String,previous_digest:String,event_digest:String,event_bytes:u64}
impl EventIntent{
    fn of(event:&ControlEvent,wire:&[u8])->Self{Self{schema:1,control:event.control.clone(),sequence:event.sequence,kind:event.kind,
        previous_id:event.previous_id.clone(),previous_digest:event.previous_digest.clone(),event_digest:hash(wire),event_bytes:wire.len() as u64}}
}
#[derive(Clone,Debug,PartialEq,Eq)]
struct State{phase:Phase,sequence:u64,claim:Option<String>}
impl State{
    fn initial()->Self{Self{phase:Phase::Ready,sequence:0,claim:None}}
    fn step(&self,event:&ControlEvent)->Result<Self>{
        ensure!(event.schema==1&&self.sequence.checked_add(1)==Some(event.sequence)&&event.sequence<=CAP,"V4 watch control sequence");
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
        ensure!(event.sequence<=limit,"V4 watch control event budget; stop only");
        Ok(Self{phase:next,sequence:event.sequence,claim})
    }
}
// A scheduler claim is in-process only. Never serialize or reconstruct it
// from historical events to restart a crashed/previous watcher.
pub(super) struct Claim{control:String,id:String}
#[derive(Debug,PartialEq,Eq)]
enum AppendOutcome{DurablyRecorded(State),UncertainAfterAttempt}
struct Control<'a>{owner:&'a Owner,key:&'a CatalogKey,root:PathBuf,lease:RootLease,witness_root:PathBuf,witness_lease:RootLease,lock:File,scope:ControlScope,marker:Blob,admission:Blob}
struct Head{state:State,previous_id:String,previous_digest:String,held:Vec<Blob>,witnesses:Vec<Blob>}
fn event_name(n:u64)->String{format!("event-{n:020}.sealed")}
fn intent_name(n:u64)->String{format!("intent-{n:020}.sealed")}
fn witness_name(n:u64)->String{format!("witness-{n:020}.sealed")}
fn fence_name(kind:Kind)->Option<&'static str>{match kind{Kind::Claim=>Some("claim-fence.sealed"),Kind::Stop=>Some("stop-fence.sealed"),_=>None}}
fn stopped(phase:Phase)->bool{matches!(phase,Phase::StopRequested|Phase::Stopped)}
// One persistent admission namespace per physical marker4 state, not per
// user-chosen path or mutable profile digest. Any occupied/incomplete root
// reserves the selected profile until a future explicitly qualified release.
fn fixed_path(owner:&Owner)->Result<PathBuf>{
    owner.current()?;let parent=owner.state.parent().context("V4 watch control state parent")?;
    ensure!(parent.canonicalize()?==parent,"V4 watch control canonical state parent");
    let name=hash(format!("CS/V4/watch-profile-control/v1/{}",owner.state_id).as_bytes());
    Ok(parent.join(format!(".cloudsync-v4-watch-{}",&name[..32])))
}
pub(super) fn ensure_uncontrolled_mutation(owner:&Owner)->Result<()>{
    let path=fixed_path(owner)?;
    absent(&owner.state.join(WATCH_ADMISSION)).context("V4 profile admission marker retained; no legacy/manual mutation")?;
    absent(&path).context("V4 profile has explicit control admission; use its live controlled watcher, no legacy/manual mutation")
}
pub(super) fn ensure_controlled_mutation(owner:&Owner,key:&CatalogKey,claim:&Claim)->Result<()>{
    let path=fixed_path(owner)?;let control=Control::open(owner,key,&path)?;let state=control.head()?.state;
    ensure!(state.phase==Phase::Running&&claim.control==control.scope.id&&state.claim.as_deref()==Some(claim.id.as_str()),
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
fn initialize(owner:&Owner,key:&CatalogKey,path:&Path)->Result<()>{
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
    fn open(owner:&'a Owner,key:&'a CatalogKey,path:&Path)->Result<Self>{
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
    fn census(&self,count:u64,claimed:bool,stop:bool)->Result<()>{
        ensure!(count<=CAP,"V4 watch control census bound");
        let mut names=vec!["control.lock".to_owned(),"control.sealed".to_owned(),"witnesses".to_owned()];
        names.extend((1..=count).map(event_name));names.extend((1..=count).map(intent_name));
        if claimed{names.push("claim-fence.sealed".into());}if stop{names.push("stop-fence.sealed".into());}
        let refs:Vec<_>=names.iter().map(String::as_str).collect();exact_names(&self.root,&refs)?;
        let names:Vec<_>=(1..=count).map(witness_name).collect();
        let refs:Vec<_>=names.iter().map(String::as_str).collect();exact_names(&self.witness_root,&refs)
    }
    fn head(&self)->Result<Head>{
        self.guard()?;
        // Count bounded entries; no unknown/staging names or holes accepted.
        let mut count=0u64;let mut claimed=false;let mut stop=false;
        for entry in fs::read_dir(&self.root)?{
            let name=entry?.file_name();count+=1;ensure!(count<=CAP*2+5,"V4 watch control entry bound");
            if name=="claim-fence.sealed"{claimed=true;}
            if name=="stop-fence.sealed"{stop=true;}
        }
        let fixed=3+u64::from(claimed)+u64::from(stop);
        ensure!(count>=fixed&&(count-fixed)%2==0,"V4 watch control partial event or marker missing");
        let count=(count-fixed)/2;self.census(count,claimed,stop)?;
        let mut state=State::initial();let mut previous_id=self.marker.id.clone();let mut previous_digest=self.marker.digest.clone();
        let mut held=Vec::new();let mut witnesses=Vec::new();
        for sequence in 1..=count{
            let(blob,wire)=Blob::open(self.root.join(event_name(sequence)),&self.lease,65536)?;
            let context=format!("{}/{}",self.scope.id,sequence);
            let event:ControlEvent=self.key.open(EVENT_DOMAIN,&context,&wire)?;
            let(intent,intent_wire)=Blob::open(self.root.join(intent_name(sequence)),&self.lease,65536)?;
            let expected=EventIntent::of(&event,&wire);
            let(witness,ww)=Blob::open(self.witness_root.join(witness_name(sequence)),&self.witness_lease,65536)?;
            ensure!(ww==intent_wire&&self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&ww)?==expected,"V4 independent transition witness differs");
            witnesses.push(witness);
            ensure!(self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&intent_wire)?==expected,"V4 watch control immutable event intent differs");
            if let Some(name)=fence_name(event.kind){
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
        ensure!(claimed==state.claim.is_some()&&stop==stopped(state.phase),"V4 watch control missing retained claim/stop event");
        let mut ids=std::collections::BTreeSet::new();
        ensure!(ids.insert(self.scope.lock_id.as_str())&&ids.insert(self.marker.id.as_str())&&ids.insert(self.admission.id.as_str()),"V4 watch control aliased marker/lock/admission");
        self.guard()?;self.census(count,claimed,stop)?;
        for blob in &held{blob.check(&self.lease)?;ensure!(ids.insert(blob.id.as_str()),"V4 watch control aliased event/fence/intent");}
        for blob in &witnesses{blob.check(&self.witness_lease)?;ensure!(ids.insert(blob.id.as_str()),"V4 watch control aliased independent witness");}
        Ok(Head{state,previous_id,previous_digest,held,witnesses})
    }
    fn append(&self,head:Head,kind:Kind,claim:Option<String>)->Result<AppendOutcome>{
        let event=ControlEvent{schema:1,control:self.scope.id.clone(),sequence:head.state.sequence+1,previous_id:head.previous_id.clone(),
            previous_digest:head.previous_digest.clone(),claim,kind};
        let next=head.state.step(&event)?;
        let context=format!("{}/{}",self.scope.id,event.sequence);
        let wire=self.key.seal(EVENT_DOMAIN,&context,&event)?;
        let issued=EventIntent::of(&event,&wire);let iw=self.key.seal(INTENT_DOMAIN,&context,&issued)?;
        ensure!(wire.len()<=65536&&iw.len()<=65536,"V4 watch control event extent");
        self.guard()?;self.census(head.state.sequence,head.state.claim.is_some(),stopped(head.state.phase))?;
        for blob in &head.held{blob.check(&self.lease)?;}for blob in &head.witnesses{blob.check(&self.witness_lease)?;}
        let path=self.root.join(event_name(event.sequence));let intent_path=self.root.join(intent_name(event.sequence));
        let witness_path=self.witness_root.join(witness_name(event.sequence));absent(&path)?;absent(&intent_path)?;absent(&witness_path)?;
        if let Some(name)=fence_name(kind){absent(&self.root.join(name))?;}
        // From the FIRST fence/intent write onward no replay or cleanup.
        // A lone witness, event or missing sticky terminal fence holds.
        let result=(||->Result<()>{
            let mut witness=Blob::create(witness_path,&self.witness_lease,&iw)?;
            ensure!(witness.read(&self.witness_lease)?==iw,"V4 independent transition witness readback");
            let fence=if let Some(name)=fence_name(kind){Some(Blob::create(self.root.join(name),&self.lease,&iw)?)}else{None};
            let mut intent=Blob::create(intent_path,&self.lease,&iw)?;
            ensure!(intent.read(&self.lease)?==iw&&self.key.open::<EventIntent>(INTENT_DOMAIN,&context,&iw)?==issued,"V4 control intent readback");
            let mut blob=Blob::create(path,&self.lease,&wire)?;
            ensure!(blob.read(&self.lease)?==wire&&self.key.open::<ControlEvent>(EVENT_DOMAIN,&context,&wire)?==event,
                "V4 watch control event readback");
            self.guard()?;self.census(event.sequence,next.claim.is_some(),stopped(next.phase))?;
            for prior in &head.held{prior.check(&self.lease)?;}for prior in &head.witnesses{prior.check(&self.witness_lease)?;}witness.check(&self.witness_lease)?;intent.check(&self.lease)?;if let Some(fence)=fence{fence.check(&self.lease)?;}blob.check(&self.lease)
        })();
        Ok(if result.is_ok(){AppendOutcome::DurablyRecorded(next)}else{AppendOutcome::UncertainAfterAttempt})
    }
    fn claim(&self)->Result<(AppendOutcome,Option<Claim>)>{
        let head=self.head()?;let id=fresh_id()?;
        let result=self.append(head,Kind::Claim,Some(id.clone()))?;
        let token=matches!(&result,AppendOutcome::DurablyRecorded(_)).then(||Claim{control:self.scope.id.clone(),id});
        Ok((result,token))
    }
    fn request(&self,kind:Kind)->Result<AppendOutcome>{
        ensure!(matches!(kind,Kind::Pause|Kind::Wake|Kind::Stop),"V4 watch control request kind");
        let head=self.head()?;let claim=head.state.claim.clone();self.append(head,kind,claim)
    }
    fn observe(&self,claim:&Claim,kind:Kind)->Result<AppendOutcome>{
        ensure!(matches!(kind,Kind::ObservePause|Kind::ObserveStop|Kind::Finish),"V4 watch control observation kind");
        let head=self.head()?;
        ensure!(claim.control==self.scope.id&&head.state.claim.as_deref()==Some(claim.id.as_str()),"V4 watch control scheduler claim drift");
        self.append(head,kind,Some(claim.id.clone()))
    }
}

fn phase_name(phase:Phase)->&'static str{match phase{Phase::Ready=>"ready",Phase::Running=>"running",Phase::PauseRequested=>"pause_requested",
    Phase::Paused=>"paused",Phase::StopRequested=>"stop_requested",Phase::Stopped=>"stopped",Phase::Finished=>"finished"}}
fn busy(error:&anyhow::Error)->bool{
    error.chain().any(|e|e.downcast_ref::<std::io::Error>().and_then(|e|e.raw_os_error()).is_some_and(|n|matches!(n,32|33)))
}
fn request_kind(action:&str)->Result<Kind>{match action{"pause"=>Ok(Kind::Pause),"wake"=>Ok(Kind::Wake),"stop"=>Ok(Kind::Stop),
    _=>anyhow::bail!("V4 watch control action must be pause, wake or stop")}}
pub(in super::super) fn cli_control_path(state:&Path)->Result<serde_json::Value>{
    let secret=master()?;let(owner,_,_)=open_owner(state,&secret)?;let path=fixed_path(&owner)?;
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
pub(in super::super) fn cli_control_status(state:&Path,path:&Path)->Result<serde_json::Value>{
    let secret=master()?;let(owner,key,_)=open_owner(state,&secret)?;let control=Control::open(&owner,&key,path)?;
    let current=control.head()?.state;
    Ok(serde_json::json!({"mode":"managed_streaming_v4_watch_control","status":"retained_control_observed","phase":phase_name(current.phase),
        "sequence":current.sequence,"scheduler_observed":matches!(current.phase,Phase::Paused|Phase::Stopped|Phase::Finished),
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
fn watch_controlled_loop(initial:Owner,key:CatalogKey,codec:LargeChunkManifestCodecV4,state:&Path,selected:&str,path:&Path,
    content:Option<&ContentSecret>,interval:u64,max_polls:u32,limit:u64,mut wait_tick:impl FnMut(u64)->Result<()>)->Result<serde_json::Value>{
    ensure!(path_allowed(selected)&&(2..=300).contains(&interval)&&(1..=MAX_POLLS).contains(&max_polls)&&
        (DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit),"V4 controlled watcher bounded scope");
    let(p,_)=initial.profile.as_ref().context("V4 controlled watcher authenticated owner")?;
    ensure!(p.selected==selected,"V4 controlled watcher exact selection");
    let material=content.map(ContentSecret::material);material_matches(p,material.as_ref())?;
    let pin=ProfilePin::current(&initial)?;let public=initial.public.clone();let public_digest=initial.public_blob.digest.clone();
    let control=Control::open(&initial,&key,path)?;
    let(claimed,token)=control.claim()?;
    let (token,mut last_sequence)=match(claimed,token){
        (AppendOutcome::DurablyRecorded(state),Some(token))=>(token,state.sequence),
        _=>return Ok(serde_json::json!({"mode":"managed_streaming_v4","status":"control_claim_unknown","terminal_hold":true,
            "automatic_sync":false,"automatic_background":false,"watch_active":false,"control_terminal_observed":false,"events":[]})),
    };
    drop(control);drop(initial);
    let mut events=Vec::<WatchEvent>::new();let mut ticks=0u64;let max_ticks=u64::from(max_polls)*interval+300;
    let mut remaining=0u64;let mut finished:Option<(&str,bool)>=None;let mut phase=Phase::Running;
    let mut terminal_observed=false;
    let (status,terminal_hold)=loop{
        let owner=match reopen_owner_pinned(state,&key,&public,&pin.public_id,&public_digest){
            Ok(value)=>value,
            Err(e) if busy(&e)&&ticks<max_ticks=>{ticks+=1;if wait_tick(ticks).is_err(){break ("control_wait_error_hold",true)}continue;},
            Err(e) if busy(&e)=>break ("control_busy_hold",true),
            Err(_)=>break ("profile_changed_or_unqualified_hold",true),
        };
        if ProfilePin::current(&owner).ok().as_ref()!=Some(&pin){break ("profile_changed_hold",true)}
        let material=content.map(ContentSecret::material);
        if owner.profile.as_ref().is_none_or(|(p,_)|material_matches(p,material.as_ref()).is_err()){break ("profile_changed_or_unqualified_hold",true)}
        let control=match Control::open(&owner,&key,path){Ok(value)=>value,Err(_)=>break ("control_history_unknown_hold",true)};
        let current=match control.head(){Ok(value)=>value.state,Err(_)=>break ("control_history_unknown_hold",true)};
        if token.control!=control.scope.id||current.claim.as_deref()!=Some(token.id.as_str()){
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
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("v4wc-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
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
        let event=|n,kind,claim|ControlEvent{schema:1,control:id.clone(),sequence:n,previous_id:String::new(),previous_digest:String::new(),claim,kind};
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
        let base=std::env::temp_dir().canonicalize()?;let owned=base.join(format!("v4wca-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let out=owned.join("o");
        for p in [&w,&s,&out]{security::create_private(p)?;}
        let source=w.join("a.bin");let mut bytes=vec![0x31u8;4*1024*1024+9];
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&source)?;file.write_all(&bytes)?;file.sync_all()?;drop(file);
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
}
