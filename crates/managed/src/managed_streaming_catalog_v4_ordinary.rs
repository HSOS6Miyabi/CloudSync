//! Ordinary sync entry, foreground/background lifecycle runner, OS-kernel
//! single-instance runner lease, crash/disconnect reconciliation, and
//! multi-epoch rearm for fresh marker4 large-file Split workspaces.
//! Legacy V1 / OrdinaryLocal / V3 profiles are never auto-adopted.
use super::*;
use super::control::{self,AppendOutcome,Claim,Control,Kind,MAX_ORDINARY_EPOCH,Phase,ReconcileEvidence};
use super::super::super::successor::chain::MAX_CHAIN_GENERATIONS;
#[cfg(test)]
use std::process::Command as ProcessCommand;

const RUNNER_LOCK_BYTES:&[u8]=b"V4-ordinary-runner-lease-v1";
const ORDINARY_TICK_MS:u64=250;
const ORDINARY_TICKS_PER_SEC:u64=4;
const ORDINARY_MAX_POLL_CAP:u32=100_000;

struct RunnerLease{
    file:File,
    path:PathBuf,
    parent_lease:RootLease,
    file_id:String,
}
impl RunnerLease{
    fn try_acquire(owner:&Owner)->Result<Option<Self>>{
        let path=control::runner_lock_path(owner)?;
        let parent=path.parent().context("V4 runner lock parent")?;
        let parent_lease=RootLease::open(parent)?;
        match fs::symlink_metadata(&path){
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                security::local_ntfs(&path)?;
                let mut file=match security::open_move_locked(&path,true){
                    Ok(f)=>f,
                    Err(err) if control::busy(&err)=>return Ok(None),
                    Err(err)=>return Err(err),
                };
                security::private_file_locked(&file)?;
                file.write_all(RUNNER_LOCK_BYTES)?;file.sync_all()?;
                let file_id=security::locked_id(&file)?;
                let lease=Self{file,path,parent_lease,file_id};
                lease.verify()?;
                Ok(Some(lease))
            }
            Ok(_)=>{
                security::ordinary(&path,false)?;
                let mut file=match fs::OpenOptions::new().read(true).write(true).share_mode(0).custom_flags(0x00200000).open(&path){
                    Ok(f)=>f,
                    Err(err) if matches!(err.raw_os_error(),Some(32|33))=>return Ok(None),
                    Err(err)=>return Err(err.into()),
                };
                security::private_file_locked(&file)?;
                security::locked_path_matches(&file,&path)?;
                let mut body=vec![0u8;RUNNER_LOCK_BYTES.len()];
                file.read_exact(&mut body)?;
                ensure!(body==RUNNER_LOCK_BYTES&&file.read(&mut [0])?==0,"V4 ordinary runner lock bytes corrupted");
                let file_id=security::locked_id(&file)?;
                let lease=Self{file,path,parent_lease,file_id};
                lease.verify()?;
                Ok(Some(lease))
            }
            Err(e)=>Err(e.into()),
        }
    }
    fn verify(&self)->Result<()>{
        self.parent_lease.verify()?;
        security::private_file_locked(&self.file)?;
        security::locked_path_matches(&self.file,&self.path)?;
        ensure!(security::locked_id(&self.file)?==self.file_id&&
            self.file.metadata()?.len()==RUNNER_LOCK_BYTES.len() as u64,
            "V4 ordinary runner lease identity/extent changed");
        Ok(())
    }
}

pub(super) fn probe_runner_alive(owner:&Owner)->Result<bool>{
    let path=control::runner_lock_path(owner)?;
    match fs::symlink_metadata(&path){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),
        Err(e)=>return Err(e.into()),
        Ok(_)=>{}
    }
    Ok(RunnerLease::try_acquire(owner)?.is_none())
}

fn open_owner_with_busy_retry(state:&Path,secret:&str)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    let start=std::time::Instant::now();
    loop{
        match open_owner(state,secret){
            Ok(v)=>return Ok(v),
            Err(e) if control::busy(&e)&&start.elapsed()<std::time::Duration::from_secs(30)=>{
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e)=>return Err(e),
        }
    }
}
fn open_owner_registered_with_busy_retry(family:Arc<ManagedFamilyLease>,secret:&str)->Result<(Owner,CatalogKey,LargeChunkManifestCodecV4)>{
    let start=std::time::Instant::now();
    loop{
        match open_owner_registered(family.clone(),secret){
            Ok(v)=>return Ok(v),
            Err(e) if control::busy(&e)&&start.elapsed()<std::time::Duration::from_secs(30)=>{
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e)=>return Err(e),
        }
    }
}

pub(crate) fn cli_ordinary_init(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,
    encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&matches!(part,4194304|8388608),"V4 ordinary init requires explicit execute, valid leaf and 4/8 MiB part");
    let secret=master()?;let content=ContentSecret::load(encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    ordinary_init_owned(state,workspace,repository,selected,compression,encrypt,part,execute,&secret,material.as_ref())
}

pub(super) fn ordinary_init_owned(state:&Path,workspace:&Path,repository:&Path,selected:&str,compression:&str,
    encrypt:bool,part:u64,execute:bool,secret:&str,material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    init_owned(state,workspace,repository,selected,compression,encrypt,part,execute,secret,material)?;
    let(owner,key,_)=open_owner(state,secret)?;
    let control_path=control::fixed_path(&owner)?;
    control::initialize(&owner,&key,&control_path)?;
    let lease=RunnerLease::try_acquire(&owner)?.context("V4 ordinary runner lock unexpectedly occupied")?;
    lease.verify()?;drop(lease);
    Ok(serde_json::json!({
        "mode":"managed_streaming_v4_ordinary","status":"ordinary_ready","epoch":1,"phase":"ready",
        "generation":0,"selected":selected,"part_bytes":part,"compression":compression,"content_crypt":encrypt,
        "control_path":control_path,"live_process_observed":false,"automatic_sync":false,
        "automatic_background":false,"explorer_badge_published":false
    }))
}
pub(crate) fn cli_ordinary_init_registered(preflight:ManagedFamilyPreflight,selected:&str,compression:&str,
    encrypt:bool,part:u64,execute:bool)->Result<serde_json::Value>{
    let secret=master()?;let content=ContentSecret::load(encrypt)?;let material=content.as_ref().map(ContentSecret::material).transpose()?;
    let (_,family)=init_registered_owner(preflight,selected,compression,encrypt,part,execute,&secret,material.as_ref())?;
    let state=family.workspace().state.join("managed-layout");
    let(owner,key,_)=open_owner_with_family(&state,&secret,Some(family))?;
    let control_path=control::fixed_path(&owner)?;
    control::initialize(&owner,&key,&control_path)?;
    let lease=RunnerLease::try_acquire(&owner)?.context("V4 ordinary runner lock unexpectedly occupied")?;
    lease.verify()?;drop(lease);
    Ok(serde_json::json!({
        "mode":"managed_streaming_v4_ordinary","status":"ordinary_ready","epoch":1,"phase":"ready",
        "generation":0,"selected":selected,"part_bytes":part,"compression":compression,"content_crypt":encrypt,
        "control_path":control_path,"live_process_observed":false,"automatic_sync":false,
        "automatic_background":false,"explorer_badge_published":false
    }))
}

pub(crate) fn cli_ordinary_enable(state:&Path,execute:bool)->Result<serde_json::Value>{
    ensure!(execute,"V4 ordinary enable requires explicit execute");
    let secret=master()?;
    ordinary_enable_owned(state,&secret)
}

pub(super) fn ordinary_enable_owned(state:&Path,secret:&str)->Result<serde_json::Value>{
    let(owner,key,codec)=open_owner(state,secret)?;
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary enable authenticated profile")?;
    let content=if p.transform.encrypt{ContentSecret::load(true)?}else{None};
    let material=content.as_ref().map(ContentSecret::material).transpose()?;
    material_matches(p,material.as_ref())?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)?;
    let head=store.inspect_committed_state(&key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material.as_ref(),&codec,||owner.current())
        .context("V4 ordinary enable refused on uncommitted/unknown repository state")?;
    drop(store);
    let control_path=control::fixed_path(&owner)?;
    control::initialize(&owner,&key,&control_path)?;
    Ok(serde_json::json!({
        "mode":"managed_streaming_v4_ordinary","status":"ordinary_ready","epoch":1,"phase":"ready",
        "generation":head.generation,"selected":p.selected,"control_path":control_path,
        "live_process_observed":false,"automatic_sync":false,"automatic_background":false,"explorer_badge_published":false
    }))
}
pub(crate) fn cli_ordinary_enable_registered(family:ManagedFamilyLease,execute:bool)->Result<serde_json::Value>{
    ensure!(execute,"V4 ordinary operation requires execute");
    let secret=master()?;

    let(owner,key,codec)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary enable authenticated profile")?;
    let content=if p.transform.encrypt{ContentSecret::load(true)?}else{None};
    let material=content.as_ref().map(ContentSecret::material).transpose()?;
    material_matches(p,material.as_ref())?;
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)?;
    let head=store.inspect_committed_state(&key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material.as_ref(),&codec,||owner.current())
        .context("V4 ordinary enable refused on uncommitted/unknown repository state")?;
    drop(store);
    let control_path=control::fixed_path(&owner)?;
    control::initialize(&owner,&key,&control_path)?;
    Ok(serde_json::json!({
        "mode":"managed_streaming_v4_ordinary","status":"ordinary_ready","epoch":1,"phase":"ready",
        "generation":head.generation,"selected":p.selected,"control_path":control_path,
        "live_process_observed":false,"automatic_sync":false,"automatic_background":false,"explorer_badge_published":false
    }))
}

pub(crate) fn cli_ordinary_run(state:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&(1..=ORDINARY_MAX_POLL_CAP).contains(&max_polls)&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary foreground run explicit scope/budget");
    let secret=master()?;let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary foreground authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_run_loop(owner,key,codec,state,content.as_ref(),interval_seconds,max_polls,generation_limit,false,
        |_|{std::thread::sleep(std::time::Duration::from_millis(ORDINARY_TICK_MS));Ok(())})
}
pub(crate) fn cli_ordinary_run_registered(family:ManagedFamilyLease,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&(1..=ORDINARY_MAX_POLL_CAP).contains(&max_polls)&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary foreground run explicit scope/budget");
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary foreground authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_run_loop(owner,key,codec,&state,content.as_ref(),interval_seconds,max_polls,generation_limit,false,
        |_|{std::thread::sleep(std::time::Duration::from_millis(ORDINARY_TICK_MS));Ok(())})
}

pub(crate) fn cli_ordinary_worker(state:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&max_polls<=ORDINARY_MAX_POLL_CAP&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary background worker explicit scope");
    let effective_polls=if max_polls==0{ORDINARY_MAX_POLL_CAP}else{max_polls};
    let secret=master()?;let(owner,key,codec)=open_owner_with_busy_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary background worker authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_run_loop(owner,key,codec,state,content.as_ref(),interval_seconds,effective_polls,generation_limit,true,
        |_|{std::thread::sleep(std::time::Duration::from_millis(ORDINARY_TICK_MS));Ok(())})
}
pub(crate) fn cli_ordinary_worker_registered(family:ManagedFamilyLease,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&max_polls<=ORDINARY_MAX_POLL_CAP&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary background worker explicit scope");
    let effective_polls=if max_polls==0{ORDINARY_MAX_POLL_CAP}else{max_polls};
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary background worker authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_run_loop(owner,key,codec,&state,content.as_ref(),interval_seconds,effective_polls,generation_limit,true,
        |_|{std::thread::sleep(std::time::Duration::from_millis(ORDINARY_TICK_MS));Ok(())})
}
pub(crate) fn cli_ordinary_worker_launch_registered(family:ManagedFamilyLease,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool,launch_token:String)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&max_polls<=ORDINARY_MAX_POLL_CAP&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary background worker explicit scope");
    let effective_polls=if max_polls==0{ORDINARY_MAX_POLL_CAP}else{max_polls};
    let secret=master()?;let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary background worker authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_run_loop_bound(owner,key,codec,&state,content.as_ref(),interval_seconds,effective_polls,generation_limit,true,
        |_|{std::thread::sleep(std::time::Duration::from_millis(ORDINARY_TICK_MS));Ok(())},Some(launch_token))
}

pub(super) fn ordinary_run_loop(initial:Owner,key:CatalogKey,codec:LargeChunkManifestCodecV4,state:&Path,
    content:Option<&ContentSecret>,interval_seconds:u64,max_polls:u32,limit:u64,is_background:bool,
    mut wait_tick:impl FnMut(u64)->Result<()>)->Result<serde_json::Value>{
    ordinary_run_loop_bound(initial,key,codec,state,content,interval_seconds,max_polls,limit,is_background,wait_tick,None)
}
fn ordinary_run_loop_bound(initial:Owner,key:CatalogKey,codec:LargeChunkManifestCodecV4,state:&Path,
    content:Option<&ContentSecret>,interval_seconds:u64,max_polls:u32,limit:u64,is_background:bool,
    mut wait_tick:impl FnMut(u64)->Result<()>,launch_token:Option<String>)->Result<serde_json::Value>{
    ensure!((1..=300).contains(&interval_seconds)&&(1..=ORDINARY_MAX_POLL_CAP).contains(&max_polls)&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&limit),"V4 ordinary run bounded scope");
    let(p,_)=initial.profile.as_ref().context("V4 ordinary authenticated owner")?;
    let selected=p.selected.clone();
    ensure!(path_allowed(&selected),"V4 ordinary selected path invalid");
    let material=content.map(ContentSecret::material).transpose()?;material_matches(p,material.as_ref())?;
    let runner_lease=RunnerLease::try_acquire(&initial)?
        .context("V4 ordinary runner already active; concurrent runner refused")?;
    let control_path=control::fixed_path(&initial)?;
    let pin=ProfilePin::current(&initial)?;
    let public=initial.public.clone();
    let public_digest=initial.public_blob.digest.clone();
    let ctl=Control::open(&initial,&key,&control_path)?;
    let(claimed,token)=match launch_token{Some(id)=>ctl.claim_correlated(id)?,None=>ctl.claim()?};
    let(token,mut last_sequence):(Claim,u64)=match(claimed,token){
        (AppendOutcome::DurablyRecorded(st),Some(tok))=>(tok,st.sequence),
        _=>return Ok(serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"control_claim_unknown","terminal_hold":true,
            "automatic_sync":false,"automatic_background":is_background,"watch_active":false,
            "control_terminal_observed":false,"events":[]
        })),
    };
    let family=initial.family.clone();drop(ctl);drop(initial);
    let ticks_per_interval=interval_seconds.saturating_mul(ORDINARY_TICKS_PER_SEC).max(1);
    let max_ticks=u64::from(max_polls).saturating_mul(ticks_per_interval).saturating_add(1200);
    let mut events=Vec::<WatchEvent>::new();
    let mut ticks=0u64;
    let mut remaining=0u64;
    let mut finished:Option<(&str,bool)>=None;
    let mut phase=Phase::Running;
    let mut terminal_observed=false;
    let(status,terminal_hold)=loop{
        if runner_lease.verify().is_err(){break ("runner_lease_lost_hold",true);}
        let owner=match reopen_owner_pinned_with_family(state,&key,&public,&pin.public_id,&public_digest,family.clone()){
            Ok(v)=>v,
            Err(e) if control::busy(&e)&&ticks<max_ticks=>{
                ticks+=1;if wait_tick(ticks).is_err(){break ("control_wait_error_hold",true);}continue;
            }
            Err(e) if control::busy(&e)=>break ("control_busy_hold",true),
            Err(_)=>break ("profile_changed_or_unqualified_hold",true),
        };
        if ProfilePin::current(&owner).ok().as_ref()!=Some(&pin){break ("profile_changed_hold",true);}
        let mat=content.map(ContentSecret::material).transpose()?;
        if owner.profile.as_ref().is_none_or(|(pr,_)|material_matches(pr,mat.as_ref()).is_err()){
            break ("profile_changed_or_unqualified_hold",true);
        }
        let ctl=match Control::open(&owner,&key,&control_path){
            Ok(v)=>v,Err(_)=>break ("control_history_unknown_hold",true),
        };
        let current=match ctl.head(){
            Ok(v)=>v.state,Err(_)=>break ("control_history_unknown_hold",true),
        };
        if token.control!=ctl.scope.id||current.epoch!=token.epoch||current.claim.as_deref()!=Some(token.id.as_str()){
            break ("control_claim_changed_hold",true);
        }
        phase=current.phase;
        if phase==Phase::StopRequested{
            match ctl.observe(&token,Kind::ObserveStop){
                Ok(AppendOutcome::DurablyRecorded(next))=>{
                    phase=next.phase;terminal_observed=true;
                    break finished.unwrap_or(("stop_observed",false));
                }
                _=>break ("control_stop_observation_unknown_hold",true),
            }
        }
        if phase==Phase::PauseRequested{
            match ctl.observe(&token,Kind::ObservePause){
                Ok(AppendOutcome::DurablyRecorded(next))=>{
                    phase=next.phase;last_sequence=next.sequence;remaining=0;
                }
                _=>break ("control_pause_observation_unknown_hold",true),
            }
        }else if phase==Phase::Running&&current.sequence!=last_sequence{
            last_sequence=current.sequence;remaining=0;
        }
        if !matches!(phase,Phase::Running|Phase::Paused){break ("control_terminal_or_unqualified_hold",true);}
        if finished.is_none()&&ticks>=max_ticks{finished=Some(("control_wait_budget_hold",true));}
        if let Some(reason)=finished{
            match ctl.observe(&token,Kind::Finish){
                Ok(AppendOutcome::DurablyRecorded(next))=>{
                    phase=next.phase;terminal_observed=true;break reason;
                }
                _=>break ("control_finish_observation_unknown_hold",true),
            }
        }
        if phase==Phase::Running&&remaining==0{
            drop(ctl);
            let poll=events.len() as u32+1;
            let observed=match poll_ordinary_owned(&owner,&key,&codec,&selected,mat.as_ref(),poll,limit,&token){
                Ok(v)=>v,Err(_)=>event(poll,PollStatus::UnknownRetainedHold,None),
            };
            let term=observed.status.terminal();
            events.push(observed);
            if term{finished=Some(("selected_poll_hold",true));}
            else if events.len()==max_polls as usize{finished=Some(("poll_budget_complete",false));}
            remaining=ticks_per_interval;
            drop(owner);
            continue;
        }
        drop(ctl);drop(owner);
        ticks+=1;
        if wait_tick(ticks).is_err(){break ("control_wait_error_hold",true);}
        if phase==Phase::Running{remaining=remaining.saturating_sub(1);}
    };
    drop(runner_lease);
    let generation=events.last().and_then(|e|e.generation);
    Ok(serde_json::json!({
        "mode":"managed_streaming_v4_ordinary","status":status,"terminal_hold":terminal_hold,
        "epoch":token.epoch,"generation":generation,"selected":selected,
        "automatic_watch_requested":true,"automatic_sync":events.iter().any(|e|!e.status.terminal()),
        "automatic_background":is_background,"watch_active":false,"generation_limit":limit,
        "interval_seconds":interval_seconds,"max_polls":max_polls,"polls":events.len(),"events":events,
        "control_phase":control::phase_name(phase),"control_terminal_observed":terminal_observed,
        "wait_ticks":ticks,"explorer_badge_published":false
    }))
}

struct WinHandleGuard(windows_sys::Win32::Foundation::HANDLE);
impl Drop for WinHandleGuard{
    fn drop(&mut self){
        unsafe{windows_sys::Win32::Foundation::CloseHandle(self.0);}
    }
}

struct WorkerRouteArgs<'a>{profile:&'a str,root:&'a Path,storage:&'a Path,token:&'a str}
fn spawn_detached_worker_no_inherit(exe:&Path,state:&Path,interval_seconds:u64,max_polls:u32,
    generation_limit:u64,secret:&str,content:Option<&ContentSecret>)->Result<(u32,WinHandleGuard)>{
    ensure!(cfg!(test),"registered CloudSync family route required");
    spawn_detached_worker_bound(exe,state,interval_seconds,max_polls,generation_limit,secret,content,None)
}
fn spawn_detached_worker_bound(exe:&Path,state:&Path,interval_seconds:u64,max_polls:u32,
    generation_limit:u64,secret:&str,content:Option<&ContentSecret>,route:Option<WorkerRouteArgs<'_>>)->Result<(u32,WinHandleGuard)>{
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Threading::{
        CreateProcessW,CREATE_NO_WINDOW,CREATE_UNICODE_ENVIRONMENT,DETACHED_PROCESS,PROCESS_INFORMATION,STARTUPINFOW,
    };
    let exe_str=exe.to_str().context("V4 ordinary executable path UTF-8")?;
    let state_str=state.to_str().context("V4 ordinary state path UTF-8")?;
    ensure!(!exe_str.contains('"')&&!state_str.contains('"'),"V4 ordinary spawn path contains quote");
    let exe_clean=exe_str.trim_end_matches('\\');
    let state_clean=state_str.trim_end_matches('\\');
    let mut exe_w:Vec<u16>=exe.as_os_str().encode_wide().collect();
    exe_w.push(0);
    let cmdline=if let Some(route)=route{
        let root=route.root.to_str().context("V4 ordinary root UTF-8")?;
        let storage=route.storage.to_str().context("V4 ordinary config UTF-8")?;
        for value in [root,storage,route.profile,route.token,exe_clean,state_clean]{
            ensure!(!value.is_empty()&&!value.contains('"')&&!value.contains(char::from(0))&&!value.ends_with('\\'),
                "V4 ordinary worker arg contains unsupported quoting/terminator");
        }
        ensure!(opaque(route.token),"launch correlation invalid");
        format!("\"{exe_clean}\" --desktop-profile \"{}\" --processor-family cloudsync managed-streaming-v4 --root \"{root}\" --state \"{state_clean}\" --storage \"{storage}\" ordinary-worker --interval-seconds {interval_seconds} --max-polls {max_polls} --generation-limit {generation_limit} --launch-token {} --execute",route.profile,route.token)
    }else{
        ensure!(cfg!(test),"registered CloudSync family route required");
        format!("\"{exe_clean}\" managed-streaming-v4 --state \"{state_clean}\" ordinary-worker --interval-seconds {interval_seconds} --max-polls {max_polls} --generation-limit {generation_limit} --execute")
    };
    let mut cmd_w:Vec<u16>=cmdline.encode_utf16().collect();
    cmd_w.push(0);

    let mut env_entries:Vec<(String,String)>=Vec::new();
    for var in ["SystemRoot","WINDIR","PATH","TEMP","TMP","USERPROFILE","LOCALAPPDATA","APPDATA","PROGRAMDATA","SystemDrive","HOMEDRIVE","HOMEPATH"]{
        if let Ok(val)=std::env::var(var){
            if !val.contains('\0'){env_entries.push((var.to_owned(),val));}
        }
    }
    env_entries.push(("CLOUDSYNC_MANAGED_MASTER".into(),secret.to_owned()));
    if let Some(c)=content{
        env_entries.push(("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD".into(),c.password.as_str().to_owned()));
        if let Some(salt)=&c.salt{
            env_entries.push(("CLOUDSYNC_MANAGED_V4_CONTENT_SALT".into(),salt.as_str().to_owned()));
        }
    }
    env_entries.sort_by(|a,b|a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut env_block:Vec<u16>=Vec::new();
    for (k,v) in env_entries{
        ensure!(!k.contains('\0')&&!v.contains('\0'),"V4 ordinary env NUL");
        env_block.extend(format!("{k}={v}").encode_utf16());
        env_block.push(0);
    }
    env_block.push(0);

    let mut si:STARTUPINFOW=unsafe{std::mem::zeroed()};
    si.cb=std::mem::size_of::<STARTUPINFOW>() as u32;
    let mut pi:PROCESS_INFORMATION=unsafe{std::mem::zeroed()};
    let ok=unsafe{
        CreateProcessW(
            exe_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT|CREATE_NO_WINDOW|DETACHED_PROCESS,
            env_block.as_ptr() as *const core::ffi::c_void,
            std::ptr::null(),
            &si,
            &mut pi,
        )
    };
    if ok==0{
        return Err(std::io::Error::last_os_error()).context("V4 ordinary CreateProcessW detached worker failed");
    }
    unsafe{windows_sys::Win32::Foundation::CloseHandle(pi.hThread);}
    Ok((pi.dwProcessId,WinHandleGuard(pi.hProcess)))
}

pub(crate) fn cli_ordinary_start_background(state:&Path,interval_seconds:u64,max_polls:u32,
    generation_limit:u64,execute:bool)->Result<serde_json::Value>{
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0,System::Threading::{GetExitCodeProcess,WaitForSingleObject}};
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&max_polls<=ORDINARY_MAX_POLL_CAP&&
        (1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary background start explicit scope");
    let secret=master()?;
    let(owner,key,_)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary background start authenticated profile")?;
    let encrypt=p.transform.encrypt;
    let content=ContentSecret::load(encrypt)?;
    material_matches(p,content.as_ref().map(ContentSecret::material).transpose()?.as_ref())?;
    ensure!(!probe_runner_alive(&owner)?,"V4 ordinary background worker already active");
    let control_path=control::fixed_path(&owner)?;
    let ctl=Control::open(&owner,&key,&control_path)?;
    let head=ctl.head()?.state;
    ensure!(head.phase==Phase::Ready,"V4 ordinary background start requires Ready control phase; reconcile or rearm first");
    let expected_epoch=head.epoch;
    let prior_sequence=head.sequence;
    let expected_claim_event=control_path.join(format!("event-{:020}.sealed",prior_sequence+1));
    let canonical_state=owner.state.clone();
    drop(ctl);drop(owner);drop(key);

    let exe=std::env::current_exe().context("V4 ordinary current executable")?;
    let(pid,proc_guard)=spawn_detached_worker_no_inherit(
        &exe,&canonical_state,interval_seconds,max_polls,generation_limit,secret.as_str(),content.as_ref()
    )?;
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(90);
    loop{
        if fs::symlink_metadata(&expected_claim_event).is_ok(){
            if let Ok((owner,key,_))=open_owner_with_busy_retry(&canonical_state,&secret){
                let alive=probe_runner_alive(&owner).unwrap_or(false);
                if let Ok(ctl)=Control::open(&owner,&key,&control_path){
                    if let Ok(h)=ctl.head(){
                        if h.state.epoch==expected_epoch&&h.state.sequence>prior_sequence{
                            return Ok(serde_json::json!({
                                "mode":"managed_streaming_v4_ordinary","status":"background_running",
                                "worker_pid":pid,"epoch":h.state.epoch,"phase":control::phase_name(h.state.phase),
                                "sequence":h.state.sequence,"live_process_observed":alive,
                                "automatic_sync":true,"automatic_background":true,"explorer_badge_published":false
                            }));
                        }
                    }
                }
            }
        }
        if unsafe{WaitForSingleObject(proc_guard.0,0)}==WAIT_OBJECT_0&&fs::symlink_metadata(&expected_claim_event).is_err(){
            let mut code=0u32;
            unsafe{GetExitCodeProcess(proc_guard.0,&mut code);}
            anyhow::bail!("V4 ordinary background worker exited before claim durable handshake: exit_code={code}");
        }
        if std::time::Instant::now()>=deadline{
            anyhow::bail!("V4 ordinary background worker handshake timed out; inspect status before retrying");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
pub(crate) fn cli_ordinary_start_registered(family:ManagedFamilyLease,profile:&str,storage:&Path,interval_seconds:u64,max_polls:u32,generation_limit:u64,execute:bool)->Result<serde_json::Value>{
    use windows_sys::Win32::{Foundation::WAIT_OBJECT_0,System::Threading::{GetExitCodeProcess,WaitForSingleObject}};
    use cloudsync_base::processor_family::ProcessorFamily;
    use cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute;
    ensure!(execute&&(1..=300).contains(&interval_seconds)&&max_polls<=ORDINARY_MAX_POLL_CAP&&(1..=MAX_CHAIN_GENERATIONS).contains(&generation_limit),"V4 ordinary background start explicit scope");
    security::ordinary(storage,false)?;let storage=storage.canonicalize()?;
    let config=family.verify_worker_route(profile,&storage)?;
    let root=family.workspace().root.clone();let state=family.workspace().state.clone();
    let secret=master()?;let(owner,key,_)=open_owner_registered(Arc::new(family),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary background start authenticated profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    material_matches(p,content.as_ref().map(ContentSecret::material).transpose()?.as_ref())?;
    ensure!(!probe_runner_alive(&owner)?,"V4 ordinary background worker already active");
    let control_path=control::fixed_path(&owner)?;let ctl=Control::open(&owner,&key,&control_path)?;
    let token=fresh_id()?;let observer=control::DetachedClaimObservation::from_ready(&ctl,token.clone())?;
    drop(ctl);drop(owner); // released actual common workspace owner, child must acquire its own
    let exe=std::env::current_exe().context("V4 ordinary current executable")?;
    let(pid,proc_guard)=spawn_detached_worker_bound(&exe,&state,interval_seconds,max_polls,generation_limit,secret.as_str(),content.as_ref(),
        Some(WorkerRouteArgs{profile,root:&root,storage:&storage,token:&token}))?;
    let deadline=std::time::Instant::now()+std::time::Duration::from_secs(90);
    loop{
        match observer.observe_claim(&key){
            Ok(Some((epoch,sequence)))=>{
                // This observer cannot obtain writer authority from the child's
                // live Workspace. Re-read actual immutable family/config/owner
                // through the common shared existing route before reporting.
                let current=cloudsync_store::remote_store::Config::read(&storage)?;
                current.require_processor_family(ProcessorFamily::CloudSync)?;
                ensure!(current.destination_fingerprint()?==config.destination_fingerprint()?,"V4 background destination changed");
                let route=RegisteredWorkspaceRoute::preflight_shared_existing(profile,&root,&state,"managed-local",ProcessorFamily::CloudSync,&current)?;
                let shared=route.open_shared_existing(&current)?;shared.verify()?;
                ensure!(shared.root==root&&shared.state==state,"V4 background owner changed");
                let process_state=unsafe{WaitForSingleObject(proc_guard.0,0)};ensure!(process_state==WAIT_OBJECT_0||process_state==258,"V4 background process observation failed");let alive=process_state==258;
                return Ok(serde_json::json!({"mode":"managed_streaming_v4_ordinary","status":if alive{"background_running"}else{"background_claim_observed_process_exited"},"worker_pid":pid,"epoch":epoch,"phase":"claim_observed","sequence":sequence,"live_process_observed":alive,"automatic_sync":alive,"automatic_background":true,"explorer_badge_published":false}));
            },
            Ok(None)=>{},
            Err(e) if control::busy(&e)=>{},
            Err(e)=>return Err(e.context("V4 background launch receipt unknown; inspect, do not retry"))
        }
        if unsafe{WaitForSingleObject(proc_guard.0,0)}==WAIT_OBJECT_0{
            let mut code=0u32;unsafe{GetExitCodeProcess(proc_guard.0,&mut code);}
            anyhow::bail!("V4 background worker exited before exact durable claim observed: exit_code={code}; inspect retained state");
        }
        if std::time::Instant::now()>=deadline{anyhow::bail!("V4 background worker claim uncertain; inspect before any retry")}
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}


pub(crate) fn cli_ordinary_control(state:&Path,action:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute,"V4 ordinary control requires explicit execute");
    let secret=master()?;
    ordinary_control_owned(state,action,&secret)
}

pub(super) fn ordinary_control_owned(state:&Path,action:&str,secret:&str)->Result<serde_json::Value>{
    let kind=control::request_kind(action)?;
    let(owner,key,_)=open_owner_with_busy_retry(state,secret)?;
    let alive=probe_runner_alive(&owner)?;
    let control_path=control::fixed_path(&owner)?;
    let ctl=Control::open(&owner,&key,&control_path)?;
    let outcome=ctl.request(kind)?;
    let canonical_action=match action{"resume"=>"wake",other=>other};
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(st)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":format!("{canonical_action}_requested"),
            "requested_action":action,"epoch":st.epoch,"phase":control::phase_name(st.phase),
            "sequence":st.sequence,"request_recorded":true,
            "scheduler_observed":false,"live_process_observed":alive,"automatic_sync":false
        }),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"held_after_attempt","terminal_hold":true,
            "request_recorded":false,"scheduler_observed":false,"live_process_observed":alive,"automatic_sync":false
        }),
    })
}
pub(crate) fn cli_ordinary_control_registered(family:ManagedFamilyLease,action:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute,"V4 ordinary operation requires execute");
    let secret=master()?;

    let kind=control::request_kind(action)?;
    let family=Arc::new(family);
    let start=std::time::Instant::now();
    let (alive,outcome)=loop{
        let(owner,key,_)=open_owner_registered_with_busy_retry(family.clone(),&secret)?;
        let alive=probe_runner_alive(&owner)?;
        let control_path=control::fixed_path(&owner)?;
        let ctl=match Control::open(&owner,&key,&control_path){
            Ok(v)=>v,
            Err(e) if control::busy(&e)&&start.elapsed()<std::time::Duration::from_secs(30)=>{
                drop(owner);std::thread::sleep(std::time::Duration::from_millis(100));continue;
            }
            Err(e)=>return Err(e),
        };
        match ctl.request(kind){
            Ok(v)=>break (alive,v),
            Err(e) if control::busy(&e)&&start.elapsed()<std::time::Duration::from_secs(30)=>{
                drop(ctl);drop(owner);std::thread::sleep(std::time::Duration::from_millis(100));continue;
            }
            Err(e)=>return Err(e),
        }
    };
    let canonical_action=match action{"resume"=>"wake",other=>other};
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(st)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":format!("{canonical_action}_requested"),
            "requested_action":action,"epoch":st.epoch,"phase":control::phase_name(st.phase),
            "sequence":st.sequence,"request_recorded":true,
            "scheduler_observed":false,"live_process_observed":alive,"automatic_sync":false
        }),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"held_after_attempt","terminal_hold":true,
            "request_recorded":false,"scheduler_observed":false,"live_process_observed":alive,"automatic_sync":false
        }),
    })
}

pub(crate) fn cli_ordinary_status(state:&Path)->Result<serde_json::Value>{
    let secret=master()?;
    ordinary_status_owned(state,&secret)
}

pub(super) fn ordinary_status_owned(state:&Path,secret:&str)->Result<serde_json::Value>{
    let(owner,key,codec)=open_owner_with_busy_retry(state,secret)?;
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary status authenticated profile")?;
    let content=if p.transform.encrypt{ContentSecret::load(true)?}else{None};
    let material=content.as_ref().map(ContentSecret::material).transpose()?;
    material_matches(p,material.as_ref())?;
    let alive=probe_runner_alive(&owner)?;
    let control_path=control::fixed_path(&owner)?;
    let control_exists=fs::symlink_metadata(&control_path).is_ok();
    let(control_status,epoch,phase,sequence,abandoned)=if control_exists{
        match Control::open(&owner,&key,&control_path).and_then(|c|c.head()){
            Ok(h)=>{
                let ab=!alive&&matches!(h.state.phase,Phase::Running|Phase::PauseRequested|Phase::Paused|Phase::StopRequested);
                ("authenticated",Some(h.state.epoch),Some(control::phase_name(h.state.phase)),Some(h.state.sequence),ab)
            }
            Err(_)=>("control_unknown_hold",None,None,None,false),
        }
    }else{
        ("uninitialized",None,None,None,false)
    };
    let data=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)
        .and_then(|store|store.inspect_committed_state(&key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
            &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material.as_ref(),&codec,||owner.current()));
    let split=p.route.explicit()?;
    Ok(match data{
        Ok(d)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"ordinary_status_observed",
            "repo_id":p.public.repo_id,"selected":p.selected,"part_bytes":split.part_bytes,
            "content_crypt":p.transform.encrypt,"control_status":control_status,"epoch":epoch,"phase":phase,"sequence":sequence,
            "live_process_observed":alive,"abandoned_claim_requires_reconcile":abandoned,
            "data_status":"clean_committed","data_hold":false,"committed_generation":d.generation,
            // At the last supported version every later change is held. The
            // background worker ends without output, so say it here.
            "generation_maximum":MAX_CHAIN_GENERATIONS,
            "changes_hold_reason":(d.generation>=MAX_CHAIN_GENERATIONS).then_some("generation_limit_hold"),
            "retained_members":d.retained_members,"logical_bytes":d.logical_bytes,"logical_digest":d.logical_digest,
            "catalog_digest":d.catalog_digest,"baseline_digest":d.baseline_digest,
            "actual_split":d.actual_split,"data_parts":d.data_parts,"explorer_badge_published":false
        }),
        Err(e)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"ordinary_status_observed",
            "repo_id":p.public.repo_id,"selected":p.selected,"part_bytes":split.part_bytes,
            "content_crypt":p.transform.encrypt,"control_status":control_status,"epoch":epoch,"phase":phase,"sequence":sequence,
            "live_process_observed":alive,"abandoned_claim_requires_reconcile":abandoned,
            "data_status":"unknown_retained_hold","data_hold":true,"diagnostic":e.to_string(),
            "explorer_badge_published":false
        }),
    })
}
pub(crate) fn cli_ordinary_status_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{
    let secret=master()?;

    let(owner,key,codec)=open_owner_registered_with_busy_retry(Arc::new(family),&secret)?;
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary status authenticated profile")?;
    let content=if p.transform.encrypt{ContentSecret::load(true)?}else{None};
    let material=content.as_ref().map(ContentSecret::material).transpose()?;
    material_matches(p,material.as_ref())?;
    let alive=probe_runner_alive(&owner)?;
    let control_path=control::fixed_path(&owner)?;
    let control_exists=fs::symlink_metadata(&control_path).is_ok();
    let(control_status,epoch,phase,sequence,abandoned)=if control_exists{
        match Control::open(&owner,&key,&control_path).and_then(|c|c.head()){
            Ok(h)=>{
                let ab=!alive&&matches!(h.state.phase,Phase::Running|Phase::PauseRequested|Phase::Paused|Phase::StopRequested);
                ("authenticated",Some(h.state.epoch),Some(control::phase_name(h.state.phase)),Some(h.state.sequence),ab)
            }
            Err(_)=>("control_unknown_hold",None,None,None,false),
        }
    }else{
        ("uninitialized",None,None,None,false)
    };
    let data=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,&owner,&p.route,REVISION)
        .and_then(|store|store.inspect_committed_state(&key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
            &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material.as_ref(),&codec,||owner.current()));
    let split=p.route.explicit()?;
    Ok(match data{
        Ok(d)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"ordinary_status_observed",
            "repo_id":p.public.repo_id,"selected":p.selected,"part_bytes":split.part_bytes,
            "content_crypt":p.transform.encrypt,"control_status":control_status,"epoch":epoch,"phase":phase,"sequence":sequence,
            "live_process_observed":alive,"abandoned_claim_requires_reconcile":abandoned,
            "data_status":"clean_committed","data_hold":false,"committed_generation":d.generation,
            "generation_maximum":MAX_CHAIN_GENERATIONS,
            "changes_hold_reason":(d.generation>=MAX_CHAIN_GENERATIONS).then_some("generation_limit_hold"),
            "retained_members":d.retained_members,"logical_bytes":d.logical_bytes,"logical_digest":d.logical_digest,
            "catalog_digest":d.catalog_digest,"baseline_digest":d.baseline_digest,
            "actual_split":d.actual_split,"data_parts":d.data_parts,"explorer_badge_published":false
        }),
        Err(e)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"ordinary_status_observed",
            "repo_id":p.public.repo_id,"selected":p.selected,"part_bytes":split.part_bytes,
            "content_crypt":p.transform.encrypt,"control_status":control_status,"epoch":epoch,"phase":phase,"sequence":sequence,
            "live_process_observed":alive,"abandoned_claim_requires_reconcile":abandoned,
            "data_status":"unknown_retained_hold","data_hold":true,"diagnostic":e.to_string(),
            "explorer_badge_published":false
        }),
    })
}

pub(crate) fn cli_ordinary_reconcile_review(state:&Path)->Result<serde_json::Value>{
    let secret=master()?;
    let(owner,key,codec)=open_owner_with_busy_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary reconcile review profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_reconcile_review_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref())
}
pub(crate) fn cli_ordinary_reconcile_review_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    let secret=master()?;
    let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary reconcile review profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_reconcile_review_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref())
}

pub(super) fn ordinary_reconcile_review_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,
    material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let runner_lease=RunnerLease::try_acquire(owner)?
        .context("V4 ordinary runner is currently alive; stop live runner instead of crash reconciliation")?;
    runner_lease.verify()?;
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary reconcile authenticated profile")?;
    material_matches(p,material)?;
    let control_path=control::fixed_path(owner)?;
    let ctl=Control::open(owner,key,&control_path)?;
    let head=ctl.head()?;
    ensure!(matches!(head.state.phase,Phase::Running|Phase::PauseRequested|Phase::Paused|Phase::StopRequested)&&
        head.state.claim.is_some(),"V4 ordinary reconcile requires non-terminal abandoned claim");
    let data=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)
        .and_then(|store|store.inspect_committed_state(key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
            &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||owner.current()));
    drop(runner_lease);
    match data{
        Ok(d)=>Ok(serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"reconcile_review_ready","reconcilable":true,
            "data_hold":false,"epoch":head.state.epoch,"sequence":head.state.sequence,
            "abandoned_phase":control::phase_name(head.state.phase),"abandoned_claim":head.state.claim,
            "prior_event_digest":head.previous_digest,"data_generation":d.generation,
            "catalog_digest":d.catalog_digest,"baseline_digest":d.baseline_digest,
            "live_process_observed":false,"automatic_restart":false
        })),
        Err(e)=>Ok(serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"reconcile_blocked_unknown_hold","reconcilable":false,
            "data_hold":true,"epoch":head.state.epoch,"sequence":head.state.sequence,
            "abandoned_phase":control::phase_name(head.state.phase),"diagnostic":e.to_string(),
            "live_process_observed":false,"automatic_restart":false
        })),
    }
}

pub(crate) fn cli_ordinary_reconcile(state:&Path,expected_epoch:u64,expected_sequence:u64,
    expected_generation:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&(1..=MAX_ORDINARY_EPOCH).contains(&expected_epoch)&&expected_generation<=MAX_CHAIN_GENERATIONS,
        "V4 ordinary reconcile requires explicit execute and reviewed epoch/sequence/generation");
    let secret=master()?;
    let(owner,key,codec)=open_owner_with_busy_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary reconcile profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_reconcile_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref(),
        expected_epoch,expected_sequence,expected_generation)
}
pub(crate) fn cli_ordinary_reconcile_registered(family:ManagedFamilyLease,expected_epoch:u64,expected_sequence:u64,
    expected_generation:u64,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&(1..=MAX_ORDINARY_EPOCH).contains(&expected_epoch)&&expected_generation<=MAX_CHAIN_GENERATIONS,
        "V4 ordinary reconcile requires explicit execute and reviewed epoch/sequence/generation");
    let secret=master()?;
    let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary reconcile profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_reconcile_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref(),
        expected_epoch,expected_sequence,expected_generation)
}

pub(super) fn ordinary_reconcile_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,
    material:Option<&ContentKeyMaterial<'_>>,expected_epoch:u64,expected_sequence:u64,expected_generation:u64)->Result<serde_json::Value>{
    let runner_lease=RunnerLease::try_acquire(owner)?
        .context("V4 ordinary runner is currently alive; cannot reconcile active runner")?;
    runner_lease.verify()?;
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary reconcile authenticated profile")?;
    material_matches(p,material)?;
    let control_path=control::fixed_path(owner)?;
    let ctl=Control::open(owner,key,&control_path)?;
    let head=ctl.head()?;
    ensure!(head.state.epoch==expected_epoch&&head.state.sequence==expected_sequence&&
        matches!(head.state.phase,Phase::Running|Phase::PauseRequested|Phase::Paused|Phase::StopRequested)&&
        head.state.claim.is_some(),"V4 ordinary reconcile reviewed control epoch/sequence/phase mismatch");
    let(store,data)=match FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)
        .and_then(|store|{
            let d=store.inspect_committed_state(key,&p.route,REVISION,&p.selected,&p.logical_id,&p.workspace_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||owner.current())?;
            Ok((store,d))
        }){
        Ok(pair)=>pair,
        Err(e)=>{
            drop(runner_lease);
            return Ok(serde_json::json!({
                "mode":"managed_streaming_v4_ordinary","status":"unknown_retained_hold","terminal_hold":true,
                "reconciled":false,"diagnostic":e.to_string(),"live_process_observed":false,"automatic_restart":false
            }));
        }
    };
    ensure!(data.generation==expected_generation,"V4 ordinary reconcile committed data generation differs from reviewed expectation");
    let(prior_witness_id,prior_witness_digest)=head.previous_witness.clone().context("V4 ordinary reconcile prior witness")?;
    let abandoned_claim=head.state.claim.clone().context("V4 ordinary reconcile claim")?;
    let evidence=ReconcileEvidence{
        schema:1,epoch:head.state.epoch,abandoned_phase:control::phase_name(head.state.phase).to_owned(),
        abandoned_claim:abandoned_claim.clone(),prior_event_id:head.previous_id.clone(),
        prior_event_digest:head.previous_digest.clone(),prior_witness_id,prior_witness_digest,
        profile_digest:blob.digest.clone(),data_generation:data.generation,
        catalog_digest:data.catalog_digest,baseline_digest:data.baseline_digest,logical_id:p.logical_id.clone(),
    };
    let outcome=ctl.append_full(head,Kind::ReconcileStop,Some(abandoned_claim),None,Some(evidence))?;
    drop(store);drop(ctl);drop(runner_lease);
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(st)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"reconciled_stopped","terminal_hold":false,
            "reconciled":true,"epoch":st.epoch,"phase":control::phase_name(st.phase),"sequence":st.sequence,
            "data_generation":data.generation,"live_process_observed":false,"automatic_restart":false
        }),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"held_after_attempt","terminal_hold":true,
            "reconciled":false,"live_process_observed":false,"automatic_restart":false
        }),
    })
}

pub(crate) fn cli_ordinary_rearm_review(state:&Path)->Result<serde_json::Value>{
    let secret=master()?;
    let(owner,key,codec)=open_owner_with_busy_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary rearm review profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_rearm_review_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref())
}
pub(crate) fn cli_ordinary_rearm_review_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    let secret=master()?;
    let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary rearm review profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_rearm_review_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref())
}

pub(super) fn ordinary_rearm_review_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,
    material:Option<&ContentKeyMaterial<'_>>)->Result<serde_json::Value>{
    let runner_lease=RunnerLease::try_acquire(owner)?
        .context("V4 ordinary runner is currently alive; cannot rearm while runner active")?;
    runner_lease.verify()?;
    let control_path=control::fixed_path(owner)?;
    let ctl=Control::open(owner,key,&control_path)?;
    let proof=ctl.with_ordinary_rearm_evidence(codec,material,|_,evidence,verify|{verify()?;Ok(evidence)})?;
    drop(ctl);drop(runner_lease);
    Ok(serde_json::json!({
        "mode":"managed_streaming_v4_ordinary","status":"ordinary_rearm_review_only","review":proof,
        "live_process_observed":false,"automatic_sync":false,"automatic_restart":false
    }))
}

pub(crate) fn cli_ordinary_rearm(state:&Path,expected_generation:u64,terminal:&str,catalog:&str,
    baseline:&str,source_digest:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&expected_generation<=MAX_CHAIN_GENERATIONS&&opaque(terminal)&&opaque(source_digest),
        "V4 ordinary rearm requires explicit execute and reviewed digests");
    let secret=master()?;
    let(owner,key,codec)=open_owner_with_busy_retry(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary rearm profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_rearm_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref(),
        expected_generation,terminal,catalog,baseline,source_digest)
}
pub(crate) fn cli_ordinary_rearm_registered(family:ManagedFamilyLease,expected_generation:u64,terminal:&str,catalog:&str,
    baseline:&str,source_digest:&str,execute:bool)->Result<serde_json::Value>{
    let state=family.existing_layout()?;let family=Arc::new(family);
    ensure!(execute&&expected_generation<=MAX_CHAIN_GENERATIONS&&opaque(terminal)&&opaque(source_digest),
        "V4 ordinary rearm requires explicit execute and reviewed digests");
    let secret=master()?;
    let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 ordinary rearm profile")?;
    let content=ContentSecret::load(p.transform.encrypt)?;
    ordinary_rearm_owned(&owner,&key,&codec,content.as_ref().map(ContentSecret::material).transpose()?.as_ref(),
        expected_generation,terminal,catalog,baseline,source_digest)
}

pub(super) fn ordinary_rearm_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,
    material:Option<&ContentKeyMaterial<'_>>,expected_generation:u64,terminal:&str,catalog:&str,
    baseline:&str,source_digest:&str)->Result<serde_json::Value>{
    if expected_generation==0{
        ensure!(catalog=="0".repeat(64)&&baseline=="0".repeat(64),"V4 genesis rearm expects zero sentinel catalog/baseline digests");
    }else{
        ensure!(opaque(catalog)&&opaque(baseline),"V4 ordinary rearm requires opaque catalog/baseline digests");
    }
    let runner_lease=RunnerLease::try_acquire(owner)?
        .context("V4 ordinary runner is currently alive; cannot rearm while runner active")?;
    runner_lease.verify()?;
    let control_path=control::fixed_path(owner)?;
    let ctl=Control::open(owner,key,&control_path)?;
    let attempted=std::cell::Cell::new(false);
    let outcome=ctl.with_ordinary_rearm_evidence(codec,material,|head,evidence,verify|{
        ensure!(evidence.data_generation==expected_generation&&evidence.terminal_event_digest==terminal&&
            evidence.catalog_digest==catalog&&evidence.baseline_digest==baseline&&evidence.source_digest==source_digest,
            "V4 ordinary rearm reviewed terminal/data/source digests differ");
        verify()?;
        let claim=head.state.claim.clone();
        attempted.set(true);
        ctl.append_full(head,Kind::Rearm,claim,Some(evidence),None)
    });
    drop(ctl);drop(runner_lease);
    let outcome=match outcome{
        Ok(v)=>v,
        Err(_) if attempted.get()=>AppendOutcome::UncertainAfterAttempt,
        Err(e)=>return Err(e),
    };
    Ok(match outcome{
        AppendOutcome::DurablyRecorded(st)=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"rearm_ready","terminal_hold":false,
            "epoch":st.epoch,"phase":control::phase_name(st.phase),"sequence":st.sequence,
            "data_generation":expected_generation,"live_process_observed":false,
            "automatic_sync":false,"automatic_restart":false
        }),
        AppendOutcome::UncertainAfterAttempt=>serde_json::json!({
            "mode":"managed_streaming_v4_ordinary","status":"held_after_attempt","terminal_hold":true,
            "live_process_observed":false,"automatic_sync":false,"automatic_restart":false
        }),
    })
}

#[cfg(test)]
mod tests{
    use super::*;
    fn blake3_hex(bytes:&[u8])->String{blake3::hash(bytes).to_hex().to_string()}

    fn incompressible_bytes(seed:&str,len:usize)->Vec<u8>{
        let mut out=vec![0u8;len];
        let mut h=blake3::Hasher::new_derive_key("cloudsync-p4-marker4-incompressible-v1");
        h.update(seed.as_bytes());
        h.finalize_xof().fill(&mut out);
        out
    }

    fn mutate_in_place(path:&Path,buf:&mut [u8],offset:usize,patch:&[u8],expected_id:&str)->Result<()>{
        use std::io::{Seek,SeekFrom};
        buf[offset..offset+patch.len()].copy_from_slice(patch);
        let start=std::time::Instant::now();
        let mut f=loop{
            match fs::OpenOptions::new().write(true).open(path){
                Ok(file)=>break file,
                Err(e) if matches!(e.raw_os_error(),Some(32|33))&&start.elapsed()<std::time::Duration::from_secs(15)=>{
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e)=>return Err(e.into()),
            }
        };
        f.seek(SeekFrom::Start(offset as u64))?;
        f.write_all(patch)?;
        f.sync_all()?;
        drop(f);
        ensure!(security::identity(path,false)?==expected_id,"P4 fixture physical FileID unexpectedly changed");
        Ok(())
    }

    fn snapshot_tree(root:&Path)->Result<std::collections::BTreeMap<PathBuf,String>>{
        fn walk(base:&Path,cur:&Path,out:&mut std::collections::BTreeMap<PathBuf,String>)->Result<()>{
            for e in fs::read_dir(cur)?{
                let e=e?;let p=e.path();let ft=e.file_type()?;
                ensure!(!ft.is_symlink(),"P4 snapshot unexpected symlink");
                let rel=p.strip_prefix(base)?.to_owned();
                if ft.is_dir(){
                    out.insert(rel,"dir".into());
                    walk(base,&p,out)?;
                }else{
                    ensure!(ft.is_file(),"P4 snapshot non-ordinary entry");
                    out.insert(rel,blake3_hex(&fs::read(&p)?));
                }
            }
            Ok(())
        }
        let mut out=std::collections::BTreeMap::new();
        walk(root,root,&mut out)?;
        Ok(out)
    }

    #[test]
    fn p4_marker4_ordinary_refuses_legacy_v1_ordinary_local_and_v3_auto_adoption()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("l-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;
        let root=RootLease::open(&owned)?;
        let secret="p4-legacy-isolation-master";

        // 1. Legacy OrdinaryLocal / V1 state & repo markers must never be adopted.
        for (idx,marker,in_repo) in [
            (0usize,"ordinary-pair.sqlite",false),
            (1,"pair.lock",false),
            (2,"profile.json",false),
            (3,"managed-profile-public.json",false),
            (4,"repository.json",true),
        ]{
            let w=owned.join(format!("w{idx}"));
            let s=owned.join(format!("s{idx}"));
            let r=owned.join(format!("r{idx}"));
            security::create_private(&w)?;
            security::create_private(&s)?;
            let src=w.join("a.bin");
            fs::write(&src,b"legacy-check-payload")?;
            let marker_path=if in_repo{
                security::create_private(&r)?;
                r.join(marker)
            }else{
                s.join(marker)
            };
            let marker_bytes=format!("legacy-marker-{marker}").into_bytes();
            fs::write(&marker_path,&marker_bytes)?;
            let before=snapshot_tree(if in_repo{&r}else{&s})?;
            assert!(ordinary_init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,secret,None).is_err(),
                "legacy marker {marker} must refuse ordinary marker4 init");
            assert!(open_owner(&s,secret).is_err(),
                "legacy marker {marker} must refuse marker4 owner open");
            assert_eq!(snapshot_tree(if in_repo{&r}else{&s})?,before,
                "legacy marker {marker} directory mutated during refusal");
        }

        // 2. Existing V3 workspace/state must never auto-adopt marker4.
        let wv3=owned.join("wv3");let sv3=owned.join("sv3");let rv3=owned.join("rv3");
        security::create_private(&wv3)?;
        fs::write(wv3.join("a.bin"),vec![0x61u8;4096])?;
        std::env::set_var("CLOUDSYNC_MANAGED_MASTER",secret);
        let v3_cfg:cloudsync_store::remote_store::Config=serde_json::from_value(serde_json::json!({
            "backend":"local","processor_family":"cloudsync","options":{"root":rv3},"credentials":{}
        }))?;
        let v3_reg_dir=tempfile::tempdir_in(&owned)?;
        let v3_reg=cloudsync_engine::workspaces::Registry::owned_fixture(&v3_reg_dir)?;
        let v3_route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight_in(
            v3_reg,"fixture-v3",&wv3,&sv3,"managed-local",false,
            cloudsync_base::processor_family::ProcessorFamily::CloudSync,&v3_cfg,true)?;
        let v3_preflight=crate::managed_local_profile::ManagedFamilyPreflight::new(
            v3_route,v3_cfg,&wv3,&sv3,Some(rv3.as_path()),"managed-local",true,true,false)?;
        let v3_init=crate::local_managed_repository::managed_split_v3_init_registered(
            v3_preflight,vec!["a.bin".into()],true,4194304)?;
        assert_eq!(v3_init["mode"],"managed_split_v3");
        let before_v3_state=snapshot_tree(&sv3)?;
        let before_v3_repo=snapshot_tree(&rv3)?;
        assert!(ordinary_enable_owned(&sv3,secret).is_err(),"V3 state must refuse marker4 ordinary enable");
        assert!(open_owner(&sv3,secret).is_err(),"V3 state must refuse marker4 owner open");
        assert_eq!(snapshot_tree(&sv3)?,before_v3_state);
        assert_eq!(snapshot_tree(&rv3)?,before_v3_repo);

        root.verify()?;
        drop(root);
        let _=fs::remove_dir_all(&owned);
        Ok(())
    }

    #[test]
    fn p4_marker4_combined_zstd_gzip_crypt_split_4mib_and_8mib_gen1_to_gen5_cold_reads_and_p2_layout_proof()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("p-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;
        let root=RootLease::open(&owned)?;
        let secret="p4-combined-transform-split-master";
        let pw_str="p4-rclone-crypt-password-alpha";
        let salt_str="p4-rclone-crypt-salt-beta";
        let content=ContentSecret{
            password:Zeroizing::new(pw_str.into()),
            salt:Some(Zeroizing::new(salt_str.into())),
            crypt:RcloneCrypt::new_with_internal_digest_key(pw_str,Some(salt_str))?,old_mark:false,
        };
        let mat=content.material()?;

        // Route A: 4 MiB portable part + Zstd + RcloneCrypt across gen1 -> gen5,
        // proving >= 2 non-empty primary Data chunks, sidecar non-split, P2 layout proof,
        // and cold reads of ALL historical generations (gen1..gen4) and latest (gen5).
        let wa=owned.join("wa");let sa=owned.join("sa");let ra=owned.join("ra");let oa=owned.join("oa");
        for d in [&wa,&sa,&oa]{security::create_private(d)?;}
        let src_a=wa.join("large-video.bin");
        let mut cur_a=incompressible_bytes("route-a-4mib-zstd-crypt",9*1024*1024+12_345);
        let mut f=security::open_move_locked(&src_a,true)?;
        f.write_all(&cur_a)?;f.sync_all()?;drop(f);
        let file_id_a=security::identity(&src_a,false)?;

        let init_a=ordinary_init_owned(&sa,&wa,&ra,"large-video.bin","zstd",true,4_194_304,true,secret,Some(&mat))?;
        assert_eq!(init_a["status"],"ordinary_ready");
        assert_eq!(init_a["part_bytes"],4_194_304);
        assert_eq!(init_a["explorer_badge_published"],false);

        let mut expected_versions_a:Vec<(Vec<u8>,String)>=Vec::new();
        // Epoch 1 foreground ordinary run commits gen1, gen2, gen3, gen4 automatically across ticks!
        expected_versions_a.push((cur_a.clone(),blake3_hex(&cur_a)));
        let(owner,key,codec)=open_owner(&sa,secret)?;
        let run_e1=ordinary_run_loop(owner,key,codec,&sa,Some(&content),1,4,8,false,|tick|{
            // Ticks 1, 5, 9 occur right after poll 1 (gen1), poll 2 (gen2), poll 3 (gen3)
            let next_gen=match tick{1=>Some(2u64),5=>Some(3),9=>Some(4),_=>None};
            if let Some(g)=next_gen{
                let patch=incompressible_bytes(&format!("patch-a-gen-{g}"),128);
                mutate_in_place(&src_a,&mut cur_a,(g as usize)*65536,&patch,&file_id_a)?;
                expected_versions_a.push((cur_a.clone(),blake3_hex(&cur_a)));
            }
            Ok(())
        })?;
        assert_eq!(run_e1["status"],"poll_budget_complete");
        assert_eq!(run_e1["terminal_hold"],false);
        assert_eq!(run_e1["generation"],4);
        assert_eq!(run_e1["control_phase"],"finished");
        assert_eq!(run_e1["events"][0]["status"],"committed_first");
        assert_eq!(run_e1["events"][1]["status"],"committed_second");
        assert_eq!(run_e1["events"][2]["status"],"committed_third");
        assert_eq!(run_e1["events"][3]["status"],"committed_fourth");

        // Verify P2 CurrentV4LayoutProof at gen4 via crate-level bridge.
        let (cat4,base4)=crate::local_managed_repository::with_current_streaming_v4_layout_at_generation(
            &sa,"large-video.bin",4,secret,Some(&mat),|proof,verify|{
                verify()?;
                assert_eq!(proof.generation(),4);
                assert_eq!(proof.source_file_id(),file_id_a);
                assert!(proof.actual_split());
                assert_eq!(proof.data_parts(),3);
                assert!(matches!(proof.manifest().data_group.outcome,WireSplitOutcome::Split{data_parts:3}));
                // Sidecar chunk must exist for encrypted transform and MUST NOT be misclassified as split.
                let sidecar=proof.manifest().sidecar_group.as_ref().context("encrypted V4 sidecar group")?;
                assert!(matches!(sidecar.outcome,WireSplitOutcome::PassThrough));
                assert_eq!(sidecar.members.len(),1);
                assert!(proof.previous_catalog_seal_digest().is_some());
                assert!(proof.previous_baseline_digest().is_some());
                verify()?;
                Ok((proof.catalog_seal_digest().to_owned(),proof.baseline_digest().to_owned()))
            })?;

        // Modify in-place while Finished -> deliberate ordinary rearm into Epoch 2 -> commit gen5!
        let patch5=incompressible_bytes("patch-a-gen-5",128);
        mutate_in_place(&src_a,&mut cur_a,5*65536,&patch5,&file_id_a)?;
        expected_versions_a.push((cur_a.clone(),blake3_hex(&cur_a)));
        // Stale gen4 CurrentV4LayoutProof must retire immediately once physical bytes drift.
        assert!(crate::local_managed_repository::with_current_streaming_v4_layout_at_generation(
            &sa,"large-video.bin",4,secret,Some(&mat),|_,_|Ok(())).is_err());

        let(owner,key,codec)=open_owner(&sa,secret)?;
        let rev=ordinary_rearm_review_owned(&owner,&key,&codec,Some(&mat))?;
        assert_eq!(rev["review"]["previous_epoch"],1);
        assert_eq!(rev["review"]["next_epoch"],2);
        assert_eq!(rev["review"]["data_generation"],4);
        assert_eq!(rev["review"]["source_changed_since_commit"],true);
        let term_d=rev["review"]["terminal_event_digest"].as_str().context("term")?.to_owned();
        let cat_d=rev["review"]["catalog_digest"].as_str().context("cat")?.to_owned();
        let base_d=rev["review"]["baseline_digest"].as_str().context("base")?.to_owned();
        let src_d=rev["review"]["source_digest"].as_str().context("src")?.to_owned();
        assert_eq!(cat_d,cat4);assert_eq!(base_d,base4);
        let rearmed=ordinary_rearm_owned(&owner,&key,&codec,Some(&mat),4,&term_d,&cat_d,&base_d,&src_d)?;
        assert_eq!(rearmed["status"],"rearm_ready");
        assert_eq!(rearmed["epoch"],2);
        drop(owner);drop(key);drop(codec);

        let(owner,key,codec)=open_owner(&sa,secret)?;
        let run_e2=ordinary_run_loop(owner,key,codec,&sa,Some(&content),1,1,8,false,|_|Ok(()))?;
        assert_eq!(run_e2["status"],"poll_budget_complete");
        assert_eq!(run_e2["generation"],5);
        assert_eq!(run_e2["events"][0]["status"],"committed_fifth");

        // Verify latest P2 CurrentV4LayoutProof resolves gen5 linked directly to gen4.
        crate::local_managed_repository::with_current_latest_streaming_v4_layout(
            &sa,"large-video.bin",secret,Some(&mat),|proof,verify|{
                verify()?;
                assert_eq!(proof.generation(),5);
                assert!(proof.actual_split());
                assert_eq!(proof.data_parts(),3);
                assert_eq!(proof.previous_catalog_seal_digest(),Some(cat4.as_str()));
                assert_eq!(proof.previous_baseline_digest(),Some(base4.as_str()));
                verify()
            })?;

        // Remove live workspace source to prove genuine restart cold read (Reassemble -> Decrypt -> Decompress)
        // for ALL retained historical generations (gen1..=gen4) AND latest generation (gen5).
        fs::remove_file(&src_a)?;
        {
            let(owner,key,codec)=open_owner(&sa,secret)?;
            for g in 1..=5u64{
                let out_path=oa.join(format!("cold-a-gen{g}.bin"));
                let arg=if g==5{None}else{Some(g)};
                let cold=read_generation_owned(&owner,&key,&codec,"large-video.bin",arg,&out_path,Some(&mat))?;
                assert_eq!(cold["status"],"cold_read_verified");
                assert_eq!(cold["generation"],g);
                assert_eq!(cold["latest_generation"],5);
                let disk_bytes=fs::read(&out_path)?;
                let disk_digest=blake3_hex(&disk_bytes);
                assert_eq!(disk_digest,expected_versions_a[(g-1) as usize].1,"Route A cold read BLAKE3 mismatch at gen{g}");
                assert_eq!(disk_bytes,expected_versions_a[(g-1) as usize].0);
                println!("P4_EVIDENCE route=4MiB_zstd_crypt gen={g} bytes={} blake3={disk_digest}",disk_bytes.len());
            }
            let explicit5=oa.join("cold-a-explicit-gen5.bin");
            let cold5=read_generation_owned(&owner,&key,&codec,"large-video.bin",Some(5),&explicit5,Some(&mat))?;
            assert_eq!(cold5["generation"],5);
            assert_eq!(blake3_hex(&fs::read(&explicit5)?),expected_versions_a[4].1);
        }

        // Route B: 8 MiB portable part + Gzip + RcloneCrypt via init_owned + ordinary_enable_owned
        // proving 8 MiB split threshold (>= 2 primary Data chunks) + post-transform shrink below 8 MiB becoming PassThrough.
        let wb=owned.join("wb");let sb=owned.join("sb");let rb=owned.join("rb");let ob=owned.join("ob");
        for d in [&wb,&sb,&ob]{security::create_private(d)?;}
        let src_b=wb.join("archive-8m.bin");
        let gen1_b=incompressible_bytes("route-b-8mib-gzip-crypt",17*1024*1024+7_777);
        let digest1_b=blake3_hex(&gen1_b);
        let mut f=security::open_move_locked(&src_b,true)?;
        f.write_all(&gen1_b)?;f.sync_all()?;drop(f);
        let file_id_b=security::identity(&src_b,false)?;

        init_owned(&sb,&wb,&rb,"archive-8m.bin","gzip",true,8_388_608,true,secret,Some(&mat))?;
        std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD",content.password.as_str());
        std::env::set_var("CLOUDSYNC_MANAGED_V4_CONTENT_SALT",content.salt.as_ref().unwrap().as_str());
        let enabled_b=ordinary_enable_owned(&sb,secret)?;
        assert_eq!(enabled_b["status"],"ordinary_ready");
        assert_eq!(enabled_b["generation"],0);

        // Highly compressible 12 MiB payload for gen2 compresses well below 8 MiB wire threshold -> non-split PassThrough!
        let compressible_b=vec![0xA5u8;12*1024*1024+33];
        let digest2_b=blake3_hex(&compressible_b);
        let(owner,key,codec)=open_owner(&sb,secret)?;
        let run_b=ordinary_run_loop(owner,key,codec,&sb,Some(&content),1,2,8,false,|tick|{
            if tick==1{
                let mut f=fs::OpenOptions::new().write(true).open(&src_b)?;
                f.set_len(compressible_b.len() as u64)?;
                f.write_all(&compressible_b)?;
                f.sync_all()?;
                drop(f);
                ensure!(security::identity(&src_b,false)?==file_id_b,"Route B FileID changed");
            }
            Ok(())
        })?;
        assert_eq!(run_b["generation"],2);
        // Verify gen2 is non-split (post-transform compressed+encrypted wire bytes < 8 MiB threshold)!
        crate::local_managed_repository::with_current_latest_streaming_v4_layout(
            &sb,"archive-8m.bin",secret,Some(&mat),|proof,verify|{
                verify()?;
                assert_eq!(proof.generation(),2);
                assert!(!proof.actual_split(),"compressible 12MiB payload must not split after gzip below 8MiB wire threshold");
                assert_eq!(proof.data_parts(),1);
                assert!(matches!(proof.manifest().data_group.outcome,WireSplitOutcome::PassThrough));
                verify()
            })?;
        fs::remove_file(&src_b)?;
        let(owner,key,codec)=open_owner(&sb,secret)?;
        let out_b1=ob.join("b-gen1.bin");
        let out_b2=ob.join("b-gen2.bin");
        assert_eq!(read_generation_owned(&owner,&key,&codec,"archive-8m.bin",Some(1),&out_b1,Some(&mat))?["generation"],1);
        assert_eq!(read_generation_owned(&owner,&key,&codec,"archive-8m.bin",Some(2),&out_b2,Some(&mat))?["generation"],2);
        assert_eq!(blake3_hex(&fs::read(&out_b1)?),digest1_b);
        assert_eq!(blake3_hex(&fs::read(&out_b2)?),digest2_b);
        println!("P4_EVIDENCE route=8MiB_gzip_crypt gen1_split_blake3={digest1_b} gen2_compressed_nonsplit_blake3={digest2_b}");

        root.verify()?;
        drop(owner);drop(key);drop(codec);
        drop(root);
        let _=fs::remove_dir_all(&owned);
        Ok(())
    }

    #[test]
    fn p4_marker4_retention_ceiling_gen8_and_512_members_hold_preserving_all_history()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("k-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;
        let root=RootLease::open(&owned)?;
        let secret="p4-retention-ceiling-master";

        // Part 1: 8-Generation Ceiling (gen1..=gen8 committed, 9th modification -> GenerationLimitHold).
        let w8=owned.join("w8");let s8=owned.join("s8");let r8=owned.join("r8");let o8=owned.join("o8");
        for d in [&w8,&s8,&o8]{security::create_private(d)?;}
        let src8=w8.join("chain8.bin");
        let mut cur8=incompressible_bytes("gen8-ceiling-seed",4*1024*1024+41);
        let mut f=security::open_move_locked(&src8,true)?;
        f.write_all(&cur8)?;f.sync_all()?;drop(f);
        let id8=security::identity(&src8,false)?;
        ordinary_init_owned(&s8,&w8,&r8,"chain8.bin","off",false,4_194_304,true,secret,None)?;

        let mut digests8=vec![blake3_hex(&cur8)];
        let(owner,key,codec)=open_owner(&s8,secret)?;
        let run8=ordinary_run_loop(owner,key,codec,&s8,None,1,9,8,false,|tick|{
            // Ticks 1, 5, 9, 13, 17, 21, 25, 29 happen immediately after polls 1..=8
            if tick>=1&&(tick-1)%4==0{
                let step=((tick-1)/4)+1; // 1..=8
                if step<=8{
                    let patch=incompressible_bytes(&format!("gen8-step-{step}"),64);
                    mutate_in_place(&src8,&mut cur8,(step as usize)*4096,&patch,&id8)?;
                    if step<=7{digests8.push(blake3_hex(&cur8));}
                }
            }
            Ok(())
        })?;
        assert_eq!(run8["status"],"selected_poll_hold");
        assert_eq!(run8["terminal_hold"],true);
        assert_eq!(run8["polls"],9);
        assert_eq!(run8["events"][7]["status"],"committed_eighth");
        assert_eq!(run8["events"][8]["status"],"generation_limit_hold");
        assert!(absent(&gen(&r8.join(DIRS[1]),9)).is_ok());

        // Changed source at gen8 must also be refused by ordinary_rearm_review_owned.
        {
            let(owner,key,codec)=open_owner(&s8,secret)?;
            assert!(ordinary_rearm_review_owned(&owner,&key,&codec,None).is_err());
        }
        let limited=ordinary_status_owned(&s8,secret)?;
        assert_eq!(limited["committed_generation"],8);
        assert_eq!(limited["changes_hold_reason"],"generation_limit_hold");
        let snap_r8=snapshot_tree(&r8)?;
        fs::remove_file(&src8)?;
        {
            let(owner,key,codec)=open_owner(&s8,secret)?;
            for g in [1u64,4,7,8]{
                let out_p=o8.join(format!("gen{g}.bin"));
                let res=read_generation_owned(&owner,&key,&codec,"chain8.bin",Some(g),&out_p,None)?;
                assert_eq!(res["generation"],g);
                assert_eq!(res["latest_generation"],8);
                let got_digest=blake3_hex(&fs::read(&out_p)?);
                assert_eq!(got_digest,digests8[(g-1) as usize]);
                println!("P4_EVIDENCE ceiling=gen8_hold verified_gen={g} blake3={got_digest}");
            }
        }
        assert_eq!(snapshot_tree(&r8)?,snap_r8);

        // Part 2: 512-Member Retention Ceiling end-to-end through ordinary_run_loop:
        // Commit 1 real 17-part group (gen1: 17 physical 4 MiB chunks <= 127 max data parts)
        // + gen2 (2 chunks) + gen3 (2 chunks) = 21 physical chunks on disk, then verify
        // 512-member budget exhaustion triggers MemberLimitHold on gen4 attempt without mutation.
        struct ExtraMembersReset;
        impl Drop for ExtraMembersReset{
            fn drop(&mut self){
                super::super::super::successor::chain::admission::set_test_extra_held_members(0);
            }
        }
        let _reset_guard=ExtraMembersReset;
        let wm=owned.join("wm");let sm=owned.join("sm");let rm=owned.join("rm");let om=owned.join("om");
        for d in [&wm,&sm,&om]{security::create_private(d)?;}
        let srcm=wm.join("wide512.bin");
        let len_17_parts:u64=16*4_194_304+19; // 17 primary Data chunks on 4 MiB route (within 508 MiB bound)
        let mut fm=security::open_move_locked(&srcm,true)?;
        fm.set_len(len_17_parts)?;
        fm.write_all(b"gen1-17-parts-header")?;
        fm.sync_all()?;drop(fm);
        let idm=security::identity(&srcm,false)?;
        ordinary_init_owned(&sm,&wm,&rm,"wide512.bin","off",false,4_194_304,true,secret,None)?;

        let mut gen3_bytes=Vec::new();
        let(owner,key,codec)=open_owner(&sm,secret)?;
        let run_m=ordinary_run_loop(owner,key,codec,&sm,None,1,4,8,false,|tick|{
            match tick{
                1=>{
                    let b2=incompressible_bytes("gen2-two-parts",4*1024*1024+17);
                    let mut f=fs::OpenOptions::new().write(true).open(&srcm)?;
                    f.set_len(b2.len() as u64)?;
                    f.write_all(&b2)?;f.sync_all()?;
                }
                5=>{
                    gen3_bytes=incompressible_bytes("gen3-two-parts-tail",4*1024*1024+23);
                    let mut f=fs::OpenOptions::new().write(true).open(&srcm)?;
                    f.set_len(gen3_bytes.len() as u64)?;
                    f.write_all(&gen3_bytes)?;f.sync_all()?;
                }
                9=>{
                    // 24 physical members (21 data + 3 sidecar) + 362 synthetic = 386; 386 + 128 = 514 > 512 -> MemberLimitHold!
                    super::super::super::successor::chain::admission::set_test_extra_held_members(362);
                    let mut f=fs::OpenOptions::new().write(true).open(&srcm)?;
                    f.write_all(b"gen4-blocked-by-512-member-cap")?;f.sync_all()?;
                }
                _=>{}
            }
            ensure!(security::identity(&srcm,false)?==idm,"512-member fixture FileID changed");
            Ok(())
        })?;
        super::super::super::successor::chain::admission::set_test_extra_held_members(0);
        assert_eq!(run_m["status"],"selected_poll_hold");
        assert_eq!(run_m["terminal_hold"],true);
        assert_eq!(run_m["polls"],4);
        assert_eq!(run_m["events"][2]["status"],"committed_third");
        assert_eq!(run_m["events"][3]["status"],"member_limit_hold");
        assert!(absent(&gen(&rm.join(DIRS[1]),4)).is_ok());

        let status_m=ordinary_status_owned(&sm,secret)?;
        assert_eq!(status_m["committed_generation"],3);
        assert_eq!(status_m["retained_members"],24);
        assert_eq!(status_m["data_status"],"clean_committed");

        fs::remove_file(&srcm)?;
        {
            let(owner,key,codec)=open_owner(&sm,secret)?;
            let out_m3=om.join("wide-gen3.bin");
            let cold_m3=read_generation_owned(&owner,&key,&codec,"wide512.bin",Some(3),&out_m3,None)?;
            assert_eq!(cold_m3["generation"],3);
            assert_eq!(fs::read(&out_m3)?,gen3_bytes);
            println!("P4_EVIDENCE ceiling=member_512_hold physical_retained_members=24 gen3_blake3={}",blake3_hex(&gen3_bytes));
        }

        root.verify()?;
        drop(root);
        let _=fs::remove_dir_all(&owned);
        Ok(())
    }

    #[test]
    fn p4_marker4_tampered_seal_missing_generation_missing_root_and_stale_claim_hold_intact()->Result<()>{
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("f-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;
        let root=RootLease::open(&owned)?;
        let secret="p4-fault-isolation-master";

        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
        for d in [&w,&s,&o]{security::create_private(d)?;}
        let src=w.join("dataset.bin");
        let mut cur=incompressible_bytes("fault-seed",4*1024*1024+53);
        let mut f=security::open_move_locked(&src,true)?;
        f.write_all(&cur)?;f.sync_all()?;drop(f);
        let orig_id=security::identity(&src,false)?;

        ordinary_init_owned(&s,&w,&r,"dataset.bin","off",false,4_194_304,true,secret,None)?;

        // Epoch 1 manual claim to capture stale token, commit gen1..=gen4, and stop epoch 1.
        let(owner,key,codec)=open_owner(&s,secret)?;
        let cpath=control::fixed_path(&owner)?;
        let ctl=Control::open(&owner,&key,&cpath)?;
        let(_,stale_tok)=ctl.claim()?;
        let stale_tok=stale_tok.context("epoch 1 token")?;
        drop(ctl);

        let mut versions=vec![cur.clone()];
        assert_eq!(poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,1,8,&stale_tok)?.status,PollStatus::CommittedFirst);
        for g in 2..=4u64{
            let patch=incompressible_bytes(&format!("fault-gen-{g}"),48);
            mutate_in_place(&src,&mut cur,(g as usize)*2048,&patch,&orig_id)?;
            versions.push(cur.clone());
            let st=poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,g as u32,8,&stale_tok)?.status;
            assert_eq!(st,committed_poll_status(g)?);
        }
        let ctl=Control::open(&owner,&key,&cpath)?;
        ctl.request(Kind::Stop)?;
        ctl.observe(&stale_tok,Kind::ObserveStop)?;
        drop(ctl);

        // Rearm into Epoch 2 and acquire fresh Epoch 2 token.
        let rev=ordinary_rearm_review_owned(&owner,&key,&codec,None)?;
        ordinary_rearm_owned(&owner,&key,&codec,None,4,
            rev["review"]["terminal_event_digest"].as_str().unwrap(),
            rev["review"]["catalog_digest"].as_str().unwrap(),
            rev["review"]["baseline_digest"].as_str().unwrap(),
            rev["review"]["source_digest"].as_str().unwrap())?;
        let ctl=Control::open(&owner,&key,&cpath)?;
        let(_,epoch2_tok)=ctl.claim()?;
        let epoch2_tok=epoch2_tok.context("epoch 2 token")?;
        drop(ctl);

        let repo_baseline=snapshot_tree(&r)?;
        let control_baseline=snapshot_tree(&cpath)?;

        // 1. Stale claim token from Epoch 1 must be deterministically rejected without mutating repo or control.
        assert!(control::ensure_controlled_mutation(&owner,&key,&stale_tok).is_err());
        assert!(poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,1,8,&stale_tok).is_err());
        {
            let ctl=Control::open(&owner,&key,&cpath)?;
            assert!(ctl.observe(&stale_tok,Kind::Finish).is_err());
        }
        assert_eq!(snapshot_tree(&r)?,repo_baseline);
        assert_eq!(snapshot_tree(&cpath)?,control_baseline);

        // 2. Replaced physical FileID at same path -> SourceIdentityConflict HOLD, zero repo mutation.
        let parked_src=owned.join("parked-orig-src.bin");
        fs::rename(&src,&parked_src)?;
        security::fixture_write_owned_file(&src,&cur)?;
        assert_ne!(security::identity(&src,false)?,orig_id);
        let id_conflict=poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,1,8,&epoch2_tok)?;
        assert_eq!(id_conflict.status,PollStatus::SourceIdentityConflict);
        assert_eq!(snapshot_tree(&r)?,repo_baseline);
        fs::remove_file(&src)?;
        fs::rename(&parked_src,&src)?;
        assert_eq!(security::identity(&src,false)?,orig_id);

        // 3. Missing intermediate generation (generation-00000000000000000002) -> UnknownRetainedHold & cold-read refusal (no fallback!).
        let gen2_file=gen(&r.join(DIRS[1]),2);
        let parked_gen2=owned.join("parked-gen2");
        fs::rename(&gen2_file,&parked_gen2)?;
        let missing_gen=poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,1,8,&epoch2_tok)?;
        assert_eq!(missing_gen.status,PollStatus::UnknownRetainedHold);
        assert!(read_generation_owned(&owner,&key,&codec,"dataset.bin",Some(1),&o.join("no-fallback-1.bin"),None).is_err());
        assert!(read_generation_owned(&owner,&key,&codec,"dataset.bin",Some(4),&o.join("no-fallback-4.bin"),None).is_err());
        fs::rename(&parked_gen2,&gen2_file)?;
        assert_eq!(snapshot_tree(&r)?,repo_baseline);

        // 4. Tampered catalog seal (flip 1 bit in generation-00000000000000000003) -> UnknownRetainedHold, all prior history untouched.
        let gen3_file=gen(&r.join(DIRS[1]),3);
        let orig_gen3=fs::read(&gen3_file)?;
        let mut flipped=orig_gen3.clone();flipped[0]^=0x01;
        fs::write(&gen3_file,&flipped)?;
        let tampered_cat=poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,1,8,&epoch2_tok)?;
        assert_eq!(tampered_cat.status,PollStatus::UnknownRetainedHold);
        assert!(read_generation_owned(&owner,&key,&codec,"dataset.bin",None,&o.join("no-tampered-read.bin"),None).is_err());
        fs::write(&gen3_file,&orig_gen3)?;
        assert_eq!(snapshot_tree(&r)?,repo_baseline);

        // 5. Missing repository root -> owner qualification fails closed & refuses open/poll without creating rogue directory.
        let parked_repo=owned.join("parked-repo");
        fs::rename(&r,&parked_repo)?;
        assert!(owner.current().is_err());
        assert!(poll_ordinary_owned(&owner,&key,&codec,"dataset.bin",None,1,8,&epoch2_tok).is_err());
        assert!(absent(&r).is_ok());
        fs::rename(&parked_repo,&r)?;
        assert!(owner.current().is_ok());
        assert_eq!(snapshot_tree(&r)?,repo_baseline);

        // 6. Tampered control event seal -> control_unknown_hold in status, zero data loss.
        drop(owner);drop(key);drop(codec);
        let ev2=cpath.join("event-00000000000000000002.sealed");
        let orig_ev2=fs::read(&ev2)?;
        let mut bad_ev2=orig_ev2.clone();bad_ev2[0]^=0x01;
        fs::write(&ev2,&bad_ev2)?;
        let bad_st=ordinary_status_owned(&s,secret)?;
        assert_eq!(bad_st["control_status"],"control_unknown_hold");
        assert_eq!(bad_st["data_status"],"clean_committed");
        assert_eq!(bad_st["committed_generation"],4);
        fs::write(&ev2,&orig_ev2)?;
        assert_eq!(snapshot_tree(&cpath)?,control_baseline);

        // Confirm all 4 retained generations remain 100% cold-readable after all fault holds!
        let(owner,key,codec)=open_owner(&s,secret)?;
        for g in 1..=4u64{
            let out_p=o.join(format!("verified-after-faults-gen{g}.bin"));
            read_generation_owned(&owner,&key,&codec,"dataset.bin",Some(g),&out_p,None)?;
            assert_eq!(fs::read(&out_p)?,versions[(g-1) as usize]);
        }
        drop(owner);drop(key);drop(codec);

        root.verify()?;
        drop(root);
        let _=fs::remove_dir_all(&owned);
        Ok(())
    }

    #[test]
    fn p4_marker4_real_cli_foreground_and_background_worker_lifecycle_crash_reconcile_and_unknown_hold()->Result<()>{
        struct ActivePidGuard(std::cell::Cell<Option<u32>>);
        impl Drop for ActivePidGuard{
            fn drop(&mut self){
                if let Some(pid)=self.0.get(){
                    let _=ProcessCommand::new("taskkill.exe").args(["/F","/PID",&pid.to_string()]).output();
                }
            }
        }
        let active_pid=ActivePidGuard(std::cell::Cell::new(None));
        let bin=std::env::current_exe()
            .ok()
            .and_then(|p|p.ancestors().skip(1).find_map(|d|{
                let c=d.join("cloudsync.exe");
                c.is_file().then_some(c)
            }))
            .unwrap_or_else(||std::env::var_os("CARGO_TARGET_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(||PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"))
                .join("debug")
                .join("cloudsync.exe"));
        ensure!(bin.is_file(),"real cloudsync.exe binary must be built in target/debug before running CLI process lifecycle test: {bin:?}");

        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("x-{}",&uuid::Uuid::new_v4().simple().to_string()[..8]));
        security::create_private(&owned)?;
        let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
        let appdata=owned.join("appdata");
        for d in [&w,&o,&appdata]{security::create_private(d)?;}
        let storage_cfg=owned.join("storage.json");
        fs::write(&storage_cfg,serde_json::to_vec(&serde_json::json!({
            "backend":"local","processor_family":"cloudsync","options":{"root":r},"credentials":{}
        }))?)?;

        let secret="p4-real-cli-master-secret";
        let pw="p4-real-cli-crypt-pw";
        let salt="p4-real-cli-crypt-salt";

        let run_cli=|args:&[&str]|->Result<(bool,i32,serde_json::Value,String)>{
            let mut cmd=ProcessCommand::new(&bin);
            cmd.env("LOCALAPPDATA",&appdata)
                .env("CLOUDSYNC_MANAGED_MASTER",secret)
                .env("CLOUDSYNC_MANAGED_V4_CONTENT_PASSWORD",pw)
                .env("CLOUDSYNC_MANAGED_V4_CONTENT_SALT",salt)
                .arg("--desktop-profile").arg("fixture-v4-cli")
                .arg("--processor-family").arg("cloudsync");
            if args.first()==Some(&"ordinary-init"){
                cmd.arg("--enroll-processor-family");
            }
            let out=cmd
                .arg("managed-streaming-v4")
                .arg("--root").arg(&w)
                .arg("--state").arg(&s)
                .arg("--storage").arg(&storage_cfg)
                .args(args)
                .output()?;
            let code=out.status.code().unwrap_or(-1);
            let stdout=String::from_utf8_lossy(&out.stdout).trim().to_owned();
            let stderr=String::from_utf8_lossy(&out.stderr).trim().to_owned();
            let parsed=serde_json::from_str::<serde_json::Value>(&stdout).unwrap_or(serde_json::Value::Null);
            Ok((out.status.success(),code,parsed,stderr))
        };

        let wait_disk=|cond:&dyn Fn()->bool,label:&str|->Result<()>{
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(90);
            while !cond(){
                if std::time::Instant::now()>=deadline{
                    anyhow::bail!("timed out waiting on disk witness for {label}");
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Ok(())
        };

        let wait_status=|pred:&dyn Fn(&serde_json::Value)->bool,label:&str|->Result<serde_json::Value>{
            let deadline=std::time::Instant::now()+std::time::Duration::from_secs(120);
            loop{
                let (ok,_,val,err)=run_cli(&["ordinary-status"])?;
                if ok&&pred(&val){return Ok(val);}
                if std::time::Instant::now()>=deadline{
                    anyhow::bail!("timed out waiting for {label}; last status={val}, stderr={err}");
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
        };

        // Create 5.02 MiB incompressible file -> 2 primary Data chunks (>= 2) after Zstd -> Split(4 MiB).
        let src=w.join("project.pak");
        let mut cur=incompressible_bytes("cli-bg-fg-seed",5*1024*1024+19_411);
        let mut f=security::open_move_locked(&src,true)?;
        f.write_all(&cur)?;f.sync_all()?;drop(f);
        let src_id=security::identity(&src,false)?;
        let mut history_digests=vec![blake3_hex(&cur)];

        // 1. ordinary-init
        let (ok,_,init_json,err)=run_cli(&[
            "ordinary-init","--workspace",w.to_str().unwrap(),"--repository",r.to_str().unwrap(),
            "--select","project.pak","--compression","zstd",
            "--part-profile","standard-4-mib","--execute"
        ])?;
        ensure!(ok,"ordinary-init failed: {err}");
        assert_eq!(init_json["status"],"ordinary_ready");
        let control_dir=PathBuf::from(init_json["control_path"].as_str().context("control_path")?);

        // 2. ordinary-start spawns real detached background cloudsync.exe worker!
        let (ok,_,start1,err)=run_cli(&["ordinary-start","--interval-seconds","1","--generation-limit","8","--execute"])?;
        ensure!(ok,"ordinary-start failed: {err}");
        assert_eq!(start1["status"],"background_running");
        assert_eq!(start1["automatic_background"],true);
        let pid1=start1["worker_pid"].as_u64().context("worker_pid 1")? as u32;
        active_pid.0.set(Some(pid1));
        println!("P4_EVIDENCE cli_bg_worker_1 pid={pid1}");

        let layout=s.join("managed-layout");
        // Wait for gen1 baseline on disk before running authenticated ordinary-status!
        wait_disk(&||layout.join(JOURNAL).join("baseline.v4").is_file(),"bg gen1 baseline.v4")?;
        let st1=wait_status(&|v|v["committed_generation"]==1&&v["live_process_observed"]==true,"bg gen1 commit")?;
        assert_eq!(st1["actual_split"],true);
        assert_eq!(st1["data_parts"],2);

        // Concurrent foreground/background start must fail closed while pid1 holds OS RunnerLease!
        let (dup_ok,_,_,_)=run_cli(&["ordinary-start","--interval-seconds","1","--execute"])?;
        assert!(!dup_ok,"competing ordinary-start must fail while background worker active");

        // 3. Pause background worker -> modify file in-place while paused -> prove NO commit while paused!
        let (ok,_,pause_req,err)=run_cli(&["ordinary-control","--action","pause","--execute"])?;
        ensure!(ok,"pause failed: {err}");
        assert_eq!(pause_req["status"],"pause_requested");
        let pause_obs_seq=pause_req["sequence"].as_u64().context("pause seq")?+1;
        wait_disk(&||control_dir.join(format!("event-{pause_obs_seq:020}.sealed")).is_file(),"bg ObservePause event")?;
        wait_status(&|v|v["phase"]=="paused"&&v["live_process_observed"]==true,"bg paused observation")?;

        let patch2=incompressible_bytes("cli-gen2",96);
        mutate_in_place(&src,&mut cur,8192,&patch2,&src_id)?;
        history_digests.push(blake3_hex(&cur));
        std::thread::sleep(std::time::Duration::from_millis(1200));
        assert!(!gen(&r.join(DIRS[1]),2).exists(),"paused worker must not commit gen2");

        // Overlapping cold-read output inside workspace must be rejected; disjoint cold-read of gen1 succeeds!
        let (bad_out_ok,_,_,_)=run_cli(&["read-generation","--path","project.pak","--generation","1","--output",w.join("illegal.pak").to_str().unwrap(),"--execute"])?;
        assert!(!bad_out_ok);
        let cold_paused=o.join("paused-gen1.pak");
        let (ok,_,cold1_json,err)=run_cli(&["read-generation","--path","project.pak","--generation","1","--output",cold_paused.to_str().unwrap(),"--execute"])?;
        ensure!(ok,"cold read while paused failed: {err}");
        assert_eq!(cold1_json["generation"],1);
        assert_eq!(blake3_hex(&fs::read(&cold_paused)?),history_digests[0]);

        // 4. Resume background worker -> commits gen2, then in-place modifications commit gen3 and gen4!
        let (ok,_,res_req,err)=run_cli(&["ordinary-control","--action","resume","--execute"])?;
        ensure!(ok,"resume failed: {err}");
        assert_eq!(res_req["requested_action"],"resume");
        wait_disk(&||layout.join(JOURNAL).join("next").join("baseline.v4").is_file(),"bg gen2 baseline.v4")?;

        for g in 3..=4u64{
            let patch=incompressible_bytes(&format!("cli-gen{g}"),96);
            mutate_in_place(&src,&mut cur,(g as usize)*8192,&patch,&src_id)?;
            history_digests.push(blake3_hex(&cur));
            wait_disk(&||gen(&layout.join(JOURNAL).join("chain"),g).join("baseline.v4").is_file(),&format!("bg gen{g} baseline.v4"))?;
        }
        wait_status(&|v|v["committed_generation"]==4&&v["phase"]=="running","bg gen4 committed")?;

        // 5. Stop background worker -> durable Stopped observation & process exit!
        let (ok,_,stop_req,err)=run_cli(&["ordinary-control","--action","stop","--execute"])?;
        ensure!(ok,"stop failed: {err}");
        let stop_obs_seq=stop_req["sequence"].as_u64().context("stop seq")?+1;
        wait_disk(&||control_dir.join(format!("event-{stop_obs_seq:020}.sealed")).is_file(),"bg ObserveStop event")?;
        wait_status(&|v|v["phase"]=="stopped"&&v["live_process_observed"]==false,"bg clean stop & exit")?;
        active_pid.0.set(None);
        // Late control request after Stopped must fail closed!
        let (late_ok,_,_,_)=run_cli(&["ordinary-control","--action","resume","--execute"])?;
        assert!(!late_ok,"late resume after Stopped must be rejected");

        // 6. Modify in-place while Stopped -> explicit ordinary-rearm into Epoch 2 -> Foreground ordinary-run commits gen5!
        let patch5=incompressible_bytes("cli-gen5",96);
        mutate_in_place(&src,&mut cur,5*8192,&patch5,&src_id)?;
        history_digests.push(blake3_hex(&cur));

        let (ok,_,rev2,err)=run_cli(&["ordinary-rearm-review"])?;
        ensure!(ok,"rearm-review epoch 1->2 failed: {err}");
        assert_eq!(rev2["review"]["source_changed_since_commit"],true);
        let (ok,_,rearm2,err)=run_cli(&[
            "ordinary-rearm","--expected-generation","4",
            "--terminal-event-digest",rev2["review"]["terminal_event_digest"].as_str().unwrap(),
            "--catalog-digest",rev2["review"]["catalog_digest"].as_str().unwrap(),
            "--baseline-digest",rev2["review"]["baseline_digest"].as_str().unwrap(),
            "--source-digest",rev2["review"]["source_digest"].as_str().unwrap(),
            "--execute"
        ])?;
        ensure!(ok,"rearm epoch 1->2 failed: {err}");
        assert_eq!(rearm2["epoch"],2);
        assert_eq!(rearm2["phase"],"ready");

        let (ok,_,fg_run,err)=run_cli(&["ordinary-run","--interval-seconds","1","--max-polls","1","--generation-limit","8","--execute"])?;
        ensure!(ok,"foreground ordinary-run gen5 failed: {err}");
        assert_eq!(fg_run["generation"],5);
        assert_eq!(fg_run["events"][0]["status"],"committed_fifth");
        assert_eq!(fg_run["control_phase"],"finished");

        // 7. Rearm into Epoch 3 -> start background worker pid2 -> kill pid2 abruptly -> reconcile -> rearm Epoch 4 -> commit gen6!
        let (ok,_,rev3,err)=run_cli(&["ordinary-rearm-review"])?;
        ensure!(ok,"rearm-review epoch 2->3 failed: {err}");
        let (ok,_,_,err)=run_cli(&[
            "ordinary-rearm","--expected-generation","5",
            "--terminal-event-digest",rev3["review"]["terminal_event_digest"].as_str().unwrap(),
            "--catalog-digest",rev3["review"]["catalog_digest"].as_str().unwrap(),
            "--baseline-digest",rev3["review"]["baseline_digest"].as_str().unwrap(),
            "--source-digest",rev3["review"]["source_digest"].as_str().unwrap(),
            "--execute"
        ])?;
        ensure!(ok,"rearm epoch 2->3 failed: {err}");

        let (ok,_,start3,err)=run_cli(&["ordinary-start","--interval-seconds","2","--generation-limit","8","--execute"])?;
        ensure!(ok,"ordinary-start epoch 3 failed: {err}");
        let pid2=start3["worker_pid"].as_u64().context("worker_pid 2")? as u32;
        active_pid.0.set(Some(pid2));
        wait_status(&|v|v["epoch"]==3&&v["live_process_observed"]==true,"epoch 3 bg running")?;

        // Abruptly terminate background worker pid2 simulating process crash/disconnect!
        let kill_out=ProcessCommand::new("taskkill.exe").args(["/F","/PID",&pid2.to_string()]).output()?;
        ensure!(kill_out.status.success(),"taskkill pid2 failed");
        active_pid.0.set(None);
        let crashed_st=wait_status(&|v|v["live_process_observed"]==false,"pid2 lease release after crash")?;
        assert_eq!(crashed_st["abandoned_claim_requires_reconcile"],true);
        assert_eq!(crashed_st["data_status"],"clean_committed");
        assert_eq!(crashed_st["committed_generation"],5);

        // Starting without reconciliation must be refused!
        let (unrec_ok,_,_,_)=run_cli(&["ordinary-start","--interval-seconds","1","--execute"])?;
        assert!(!unrec_ok,"must refuse restart on unreconciled abandoned claim");

        let (ok,_,rec_rev,err)=run_cli(&["ordinary-reconcile-review"])?;
        ensure!(ok,"reconcile-review failed: {err}");
        assert_eq!(rec_rev["reconcilable"],true);
        let seq3=rec_rev["sequence"].as_u64().context("seq3")?.to_string();
        let (ok,_,rec_done,err)=run_cli(&[
            "ordinary-reconcile","--expected-epoch","3","--expected-sequence",&seq3,"--expected-generation","5","--execute"
        ])?;
        ensure!(ok,"ordinary-reconcile failed: {err}");
        assert_eq!(rec_done["status"],"reconciled_stopped");

        // Modify in-place -> rearm Epoch 4 -> commit gen6!
        let patch6=incompressible_bytes("cli-gen6",96);
        mutate_in_place(&src,&mut cur,6*8192,&patch6,&src_id)?;
        history_digests.push(blake3_hex(&cur));

        let (ok,_,rev4,err)=run_cli(&["ordinary-rearm-review"])?;
        ensure!(ok,"rearm-review epoch 3->4 failed: {err}");
        let (ok,_,_,err)=run_cli(&[
            "ordinary-rearm","--expected-generation","5",
            "--terminal-event-digest",rev4["review"]["terminal_event_digest"].as_str().unwrap(),
            "--catalog-digest",rev4["review"]["catalog_digest"].as_str().unwrap(),
            "--baseline-digest",rev4["review"]["baseline_digest"].as_str().unwrap(),
            "--source-digest",rev4["review"]["source_digest"].as_str().unwrap(),
            "--execute"
        ])?;
        ensure!(ok,"rearm epoch 3->4 failed: {err}");

        let (ok,_,fg6,err)=run_cli(&["ordinary-run","--interval-seconds","1","--max-polls","1","--generation-limit","8","--execute"])?;
        ensure!(ok,"foreground gen6 failed: {err}");
        assert_eq!(fg6["generation"],6);
        assert_eq!(fg6["events"][0]["status"],"committed_sixth");

        // 8. Restart cold read verification of ALL historical generations (gen1..=gen5) AND latest (gen6) with source absent!
        let parked_live=owned.join("parked-live.pak");
        fs::rename(&src,&parked_live)?;
        for g in 1..=6u64{
            let out_p=o.join(format!("cli-cold-gen{g}.pak"));
            let g_str=g.to_string();
            let args:Vec<&str>=if g==6{
                vec!["read-generation","--path","project.pak","--output",out_p.to_str().unwrap(),"--execute"]
            }else{
                vec!["read-generation","--path","project.pak","--generation",&g_str,"--output",out_p.to_str().unwrap(),"--execute"]
            };
            let (ok,_,rj,err)=run_cli(&args)?;
            ensure!(ok,"CLI cold read gen{g} failed: {err}");
            assert_eq!(rj["generation"],g);
            assert_eq!(rj["latest_generation"],6);
            let got_digest=blake3_hex(&fs::read(&out_p)?);
            assert_eq!(got_digest,history_digests[(g-1) as usize],"CLI cold read BLAKE3 mismatch at gen{g}");
            println!("P4_EVIDENCE cli_cold_read gen={g} latest=6 blake3={got_digest}");
        }
        fs::rename(&parked_live,&src)?;

        // 9. Sticky unknown_retained_hold: crash during Epoch 5 with an incomplete mid-transaction attempt marker
        // must refuse reconciliation/replay (non-zero HOLD exit) and keep all gen1..=gen6 history intact!
        let (ok,_,rev5,err)=run_cli(&["ordinary-rearm-review"])?;
        ensure!(ok,"rearm-review epoch 4->5 failed: {err}");
        let (ok,_,_,err)=run_cli(&[
            "ordinary-rearm","--expected-generation","6",
            "--terminal-event-digest",rev5["review"]["terminal_event_digest"].as_str().unwrap(),
            "--catalog-digest",rev5["review"]["catalog_digest"].as_str().unwrap(),
            "--baseline-digest",rev5["review"]["baseline_digest"].as_str().unwrap(),
            "--source-digest",rev5["review"]["source_digest"].as_str().unwrap(),
            "--execute"
        ])?;
        ensure!(ok,"rearm epoch 4->5 failed: {err}");

        let (ok,_,start5,err)=run_cli(&["ordinary-start","--interval-seconds","5","--generation-limit","8","--execute"])?;
        ensure!(ok,"ordinary-start epoch 5 failed: {err}");
        let pid3=start5["worker_pid"].as_u64().context("worker_pid 3")? as u32;
        active_pid.0.set(Some(pid3));
        wait_status(&|v|v["epoch"]==5&&v["live_process_observed"]==true,"epoch 5 bg running")?;
        let kill3=ProcessCommand::new("taskkill.exe").args(["/F","/PID",&pid3.to_string()]).output()?;
        ensure!(kill3.status.success(),"taskkill pid3 failed");
        active_pid.0.set(None);
        let st_before_attempt=wait_status(&|v|v["live_process_observed"]==false,"pid3 crashed")?;
        let seq5=st_before_attempt["sequence"].as_u64().context("seq5")?.to_string();

        // Inject incomplete attempt marker simulating interrupted commit / lost receipt before catalog head.
        let orphan_attempt=r.join(DIRS[2]).join("chain-00000000000000000007.attempt");
        fs::write(&orphan_attempt,b"interrupted-attempt-witness")?;
        let repo_hold_snap=snapshot_tree(&r)?;

        let (ok,_,hold_st,_)=run_cli(&["ordinary-status"])?;
        assert!(ok,"ordinary-status must remain observable under data hold");
        assert_eq!(hold_st["data_status"],"unknown_retained_hold");
        assert_eq!(hold_st["data_hold"],true);

        let (ok,_,hold_rev,_)=run_cli(&["ordinary-reconcile-review"])?;
        assert!(ok,"ordinary-reconcile-review must report blocked hold cleanly");
        assert_eq!(hold_rev["status"],"reconcile_blocked_unknown_hold");
        assert_eq!(hold_rev["reconcilable"],false);

        let (rec_hold_ok,rec_hold_code,rec_hold_json,_)=run_cli(&[
            "ordinary-reconcile","--expected-epoch","5","--expected-sequence",&seq5,"--expected-generation","6","--execute"
        ])?;
        assert!(!rec_hold_ok&&rec_hold_code!=0,"ordinary-reconcile must fail closed with non-zero HOLD exit on unknown attempt");
        assert_eq!(rec_hold_json["status"],"unknown_retained_hold");
        assert_eq!(rec_hold_json["terminal_hold"],true);
        assert_eq!(snapshot_tree(&r)?,repo_hold_snap,"repository mutated during sticky unknown_retained_hold");

        root.verify()?;
        drop(root);
        let _=fs::remove_dir_all(&owned);
        Ok(())
    }
}
