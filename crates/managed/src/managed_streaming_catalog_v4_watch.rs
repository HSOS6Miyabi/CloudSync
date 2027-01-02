//! Explicit foreground bounded automatic selected-file watch for the fresh
//! marker4 profile only. No OS background service, existing V1/V3 migration,
//! deletion propagation, replay, rename/adoption, generation>3 or ID7 caller.
use super::*;
#[path="managed_streaming_catalog_v4_watch_control.rs"] mod control;
#[path="managed_streaming_catalog_v4_ordinary.rs"] pub(crate) mod ordinary;
use super::super::successor::SecondOutcome;
use super::super::successor::chain::{ChainSyncOutcome,MAX_CHAIN_GENERATIONS,ThirdOutcome};
const MAX_POLLS:u32=120;
const DEFAULT_GENERATION:u64=2;
const MAX_GENERATION:u64=3;
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
enum PollStatus{
    CommittedFirst,CommittedSecond,CommittedThird,
    CommittedFourth,CommittedFifth,CommittedSixth,CommittedSeventh,CommittedEighth,
    NoChange,
    /// Another program holds the source, or saved it during this poll. The next
    /// poll qualifies journal and source anew.
    SourceWaiting,
    SourceMissingHold,SourceIdentityConflict,SourceUnqualifiedHold,GenerationLimitHold,MemberLimitHold,
    UnknownRetainedHold,ProfileChangedHold,
}
impl PollStatus{
    fn terminal(self)->bool{
        !matches!(self,
            Self::CommittedFirst|Self::CommittedSecond|Self::CommittedThird|
            Self::CommittedFourth|Self::CommittedFifth|Self::CommittedSixth|
            Self::CommittedSeventh|Self::CommittedEighth|Self::NoChange|Self::SourceWaiting)
    }
    fn committed(self)->bool{!self.terminal()&&!matches!(self,Self::NoChange|Self::SourceWaiting)}
}
fn committed_poll_status(generation:u64)->Result<PollStatus>{
    Ok(match generation{
        1=>PollStatus::CommittedFirst,2=>PollStatus::CommittedSecond,3=>PollStatus::CommittedThird,
        4=>PollStatus::CommittedFourth,5=>PollStatus::CommittedFifth,6=>PollStatus::CommittedSixth,
        7=>PollStatus::CommittedSeventh,8=>PollStatus::CommittedEighth,
        _=>anyhow::bail!("V4 unsupported committed poll generation"),
    })
}
#[derive(Debug,Serialize)]
struct WatchEvent{poll:u32,status:PollStatus,generation:Option<u64>}
#[derive(Clone,Debug,PartialEq,Eq)]
struct ProfilePin{digest:String,file_id:String,public_id:String,workspace_id:String,state_id:String,repository_id:String,
    selected:String,logical_id:String}
impl ProfilePin{
    fn current(owner:&Owner)->Result<Self>{
        owner.current()?;let(p,blob)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
        Ok(Self{digest:blob.digest.clone(),file_id:blob.id.clone(),public_id:owner.public_blob.id.clone(),workspace_id:p.workspace_id.clone(),
            state_id:p.state_id.clone(),repository_id:p.repository_id.clone(),selected:p.selected.clone(),logical_id:p.logical_id.clone()})
    }
}
fn event(poll:u32,status:PollStatus,generation:Option<u64>)->WatchEvent{WatchEvent{poll,status,generation}}
/// The source stays open to other programs while it is read, so it can be saved
/// at any time, also during the last checks of a commit. A finished commit then
/// stands; anything else is left to the next poll. That poll first requires a
/// complete committed journal and holds there if an attempt is really unfinished.
fn settle(poll:u32,generation:u64,result:Result<WatchEvent>,unchanged:bool,source_moved:bool)->Result<WatchEvent>{
    match result{
        Ok(done) if unchanged||source_moved&&done.status.committed()=>Ok(done),
        _ if source_moved=>Ok(event(poll,PollStatus::SourceWaiting,Some(generation))),
        Ok(_)=>Ok(event(poll,PollStatus::UnknownRetainedHold,None)),
        Err(e)=>Err(e),
    }
}
fn source_waiting(error:&cloudsync_base::upload_source::UploadSourceError)->bool{
    use cloudsync_base::upload_source::UploadSourceError::{Busy,Changed,Linked};
    matches!(error,Busy|Changed|Linked)
}
fn poll_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,selected:&str,material:Option<&ContentKeyMaterial<'_>>,poll:u32,limit:u64,admission:Option<&control::Claim>)->Result<WatchEvent>{
    let(p,blob)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
    ensure!(path_allowed(selected)&&selected==p.selected,"V4 watch selected path differs");material_matches(p,material)?;
    match admission{Some(claim)=>control::ensure_controlled_mutation(owner,key,claim)?,None=>control::ensure_uncontrolled_mutation(owner)?,}
    // Same held repository writer for authentication, local observation and
    // any actual mutation. Never inspect/import an alternative profile.
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let inspected=if limit==3&&exact_names(&p.repository.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002","generation-00000000000000000003"]).is_ok(){
        store.inspect_third_watch_head(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,&p.state.join(JOURNAL),
            &blob.digest,material,codec,||owner.current())
    }else{
        store.inspect_watch_head(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,
            &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,||owner.current())
    };
    let head=match inspected{
        Ok(value)=>value,Err(_)=>return Ok(event(poll,PollStatus::UnknownRetainedHold,None))
    };
    let source=p.workspace.join(selected);
    match fs::symlink_metadata(&source){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(event(poll,PollStatus::SourceMissingHold,Some(head.generation))),
        Err(_)=>return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation))),
        Ok(_)=>{}
    }
    let opened=(||->Result<(cloudsync_base::upload_source::StableUploadSource,File)>{
        v4_resident_metadata(&security::ordinary(&source,false)?)?;
        ensure!(source.canonicalize()?==source,"V4 watch canonical source");
        let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;let file=source_guard.open_reader()?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&source)?;
        v4_resident_metadata(&file.metadata()?)?;Ok((source_guard,file))
    })();
    let (source_guard,mut file)=match opened{Ok(f)=>f,
        Err(e) if e.downcast_ref().is_some_and(source_waiting)=>return Ok(event(poll,PollStatus::SourceWaiting,Some(head.generation))),
        Err(_)=>return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation)))};
    let id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
    if head.source_id.as_deref().is_some_and(|old|old!=id){
        return Ok(event(poll,PollStatus::SourceIdentityConflict,Some(head.generation)))
    }
    ensure!(bytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 watch source size bound");
    let check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;owner.current()?;store.guard()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
        v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
        ensure!(security::locked_id(f)?==id&&meta.len()==bytes,"V4 watch held selected source changed");Ok(())};
    let result=(||->Result<WatchEvent>{
    check(&file)?;
    // First/second put routes independently full-hash the same held source;
    // do not repeat that whole read merely for scheduling. At the current
    // generation bound, differing extent is already a terminal limit; only
    // same-extent terminal generation requires content comparison for no-op.
    let digest=if head.generation==limit&&head.logical_bytes==bytes{
        let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
        while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
        ensure!(file.read(&mut [0])?==0,"V4 watch source EOF");check(&file)?;Some(h.finalize().to_hex().to_string())
    }else{None};
    // The outer non-interfering stable source observation remains live across all actual
    // inner routes, including their independent source reopen and full proof.
    let result=match head.generation{
        0=>{
            match store.export_attach_selected_first(key,p.route.clone(),REVISION,&p.workspace,selected,&p.logical_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),p.transform.clone(),material,codec,
                ||check(&file),0)?{
                FirstCommitV4::CommittedPhysicalHead=>event(poll,PollStatus::CommittedFirst,Some(1)),
                _=>event(poll,PollStatus::UnknownRetainedHold,None),
            }
        },
        1=>{
            match store.sync_second_selected(key,&p.route,REVISION,&p.workspace,&p.workspace_id,selected,&p.logical_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||check(&file),0)?{
                SecondOutcome::NoChange=>event(poll,PollStatus::NoChange,Some(1)),
                SecondOutcome::CommittedGeneration2=>event(poll,PollStatus::CommittedSecond,Some(2)),
                SecondOutcome::UncertainAfterAttempt=>event(poll,PollStatus::UnknownRetainedHold,None),
            }
        },
        2 if limit==3=>{
            match store.sync_third_selected(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace,&p.workspace_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||check(&file),0)?{
                ThirdOutcome::NoChange=>event(poll,PollStatus::NoChange,Some(2)),
                ThirdOutcome::CommittedGeneration3=>event(poll,PollStatus::CommittedThird,Some(3)),
                ThirdOutcome::UncertainAfterAttempt=>event(poll,PollStatus::UnknownRetainedHold,None),
            }
        },
        2=>{
            if head.logical_bytes!=bytes||head.logical_digest.as_deref()!=digest.as_deref(){
                // Legacy/default watch is explicitly bounded at generation2.
                // No implicit opt-in or stale first proof fallback;
                // retain the verified metadata and report a limit, not sync.
                event(poll,PollStatus::GenerationLimitHold,Some(2))
            }else{
                let digest=digest.as_deref().context("V4 watch latest source digest")?;
                store.with_current_second_layout(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace,&p.workspace_id,
                    &p.state.join(JOURNAL),&blob.digest,material,codec,||check(&file),|proof,verify|{
                        verify()?;ensure!(proof.generation()==2&&proof.source_file_id()==id&&proof.row().logical_digest==digest,
                            "V4 watch latest no-op proof differs");verify()
                    })?;
                event(poll,PollStatus::NoChange,Some(2))
            }
        },
        3 if limit==3=>{
            if head.logical_bytes!=bytes||head.logical_digest.as_deref()!=digest.as_deref(){
                event(poll,PollStatus::GenerationLimitHold,Some(3))
            }else{
                // Reopen all three metadata/member proofs while the same
                // exact current source is held; no output or fourth attempt.
                let exact=store.inspect_third_watch_head(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,
                    &p.state.join(JOURNAL),&blob.digest,material,codec,||check(&file))?;
                ensure!(exact.generation==3&&exact.source_id.as_deref()==Some(id.as_str())&&exact.logical_bytes==bytes&&
                    exact.logical_digest.as_deref()==digest.as_deref(),"V4 third watcher latest proof differs");
                event(poll,PollStatus::NoChange,Some(3))
            }
        },
        _=>event(poll,PollStatus::UnknownRetainedHold,None),
    };
    Ok(result)
    })();
    let source_moved=source_guard.verify_unchanged().is_err_and(|e|source_waiting(&e))&&
        owner.current().is_ok()&&store.guard().is_ok();
    settle(poll,head.generation,result,check(&file).is_ok(),source_moved)
}
fn poll_ordinary_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,selected:&str,
    material:Option<&ContentKeyMaterial<'_>>,poll:u32,limit:u64,admission:&control::Claim)->Result<WatchEvent>{
    let(p,blob)=owner.profile.as_ref().context("V4 ordinary watch authenticated profile")?;
    ensure!(path_allowed(selected)&&selected==p.selected&&(1..=MAX_CHAIN_GENERATIONS).contains(&limit),
        "V4 ordinary watch selected path/generation bound");
    material_matches(p,material)?;
    control::ensure_controlled_mutation(owner,key,admission)?;
    let store=match FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION){
        Ok(s)=>s,
        Err(_)=>return Ok(event(poll,PollStatus::UnknownRetainedHold,None)),
    };
    let head=match store.inspect_committed_state(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||owner.current()){
        Ok(value)=>value,
        Err(_)=>return Ok(event(poll,PollStatus::UnknownRetainedHold,None)),
    };
    let source=p.workspace.join(selected);
    match fs::symlink_metadata(&source){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(event(poll,PollStatus::SourceMissingHold,Some(head.generation))),
        Err(_)=>return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation))),
        Ok(_)=>{}
    }
    let opened=(||->Result<(cloudsync_base::upload_source::StableUploadSource,File)>{
        v4_resident_metadata(&security::ordinary(&source,false)?)?;
        ensure!(source.canonicalize()?==source,"V4 ordinary canonical source");
        let source_guard=cloudsync_base::upload_source::StableUploadSource::open(&source)?;let file=source_guard.open_reader()?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&source)?;
        v4_resident_metadata(&file.metadata()?)?;Ok((source_guard,file))
    })();
    let (source_guard,mut file)=match opened{Ok(f)=>f,
        Err(e) if e.downcast_ref().is_some_and(source_waiting)=>return Ok(event(poll,PollStatus::SourceWaiting,Some(head.generation))),
        Err(_)=>return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation)))};
    let id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
    if head.source_id.as_deref().is_some_and(|old|old!=id){
        return Ok(event(poll,PollStatus::SourceIdentityConflict,Some(head.generation)));
    }
    if bytes>LargeScaleLimits::standard_large().max_logical_bytes{
        return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation)));
    }
    let check=|f:&File|->Result<()>{source_guard.verify_unchanged()?;
        owner.current()?;store.guard()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
        v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
        ensure!(security::locked_id(f)?==id&&meta.len()==bytes,"V4 ordinary held selected source changed");Ok(())
    };
    let result=(||->Result<WatchEvent>{
    check(&file)?;
    if head.generation>=limit{
        if head.logical_bytes!=bytes{
            return Ok(event(poll,PollStatus::GenerationLimitHold,Some(head.generation)));
        }
        let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
        while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
        ensure!(file.read(&mut [0])?==0,"V4 ordinary source EOF");check(&file)?;
        let digest=h.finalize().to_hex().to_string();
        if head.logical_digest.as_deref()!=Some(digest.as_str()){
            return Ok(event(poll,PollStatus::GenerationLimitHold,Some(head.generation)));
        }
        let exact=store.inspect_committed_state(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,
            &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||check(&file))?;
        ensure!(exact.generation==head.generation&&exact.source_id.as_deref()==Some(id.as_str())&&
            exact.logical_bytes==bytes&&exact.logical_digest.as_deref()==Some(digest.as_str()),
            "V4 ordinary terminal limit no-op proof differs");
        return Ok(event(poll,PollStatus::NoChange,Some(head.generation)));
    }
    let result=match head.generation{
        0=>{
            match store.export_attach_selected_first(key,p.route.clone(),REVISION,&p.workspace,selected,&p.logical_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),p.transform.clone(),material,codec,||check(&file),0)?{
                FirstCommitV4::CommittedPhysicalHead=>event(poll,PollStatus::CommittedFirst,Some(1)),
                _=>event(poll,PollStatus::UnknownRetainedHold,None),
            }
        }
        1=>{
            match store.sync_second_selected(key,&p.route,REVISION,&p.workspace,&p.workspace_id,selected,&p.logical_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,||check(&file),0)?{
                SecondOutcome::NoChange=>event(poll,PollStatus::NoChange,Some(1)),
                SecondOutcome::CommittedGeneration2=>event(poll,PollStatus::CommittedSecond,Some(2)),
                SecondOutcome::UncertainAfterAttempt=>event(poll,PollStatus::UnknownRetainedHold,None),
            }
        }
        g if (2..MAX_CHAIN_GENERATIONS).contains(&g)=>{
            match store.sync_chain_generation_selected(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace,&p.workspace_id,
                &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,codec,g,||check(&file),0)?{
                ChainSyncOutcome::NoChange{generation}=>event(poll,PollStatus::NoChange,Some(generation)),
                ChainSyncOutcome::Committed{generation}=>event(poll,committed_poll_status(generation)?,Some(generation)),
                ChainSyncOutcome::GenerationLimitHold{generation}=>event(poll,PollStatus::GenerationLimitHold,Some(generation)),
                ChainSyncOutcome::MemberLimitHold{generation,..}=>event(poll,PollStatus::MemberLimitHold,Some(generation)),
                ChainSyncOutcome::UncertainAfterAttempt=>event(poll,PollStatus::UnknownRetainedHold,None),
            }
        }
        _=>event(poll,PollStatus::UnknownRetainedHold,None),
    };
    Ok(result)
    })();
    let source_moved=source_guard.verify_unchanged().is_err_and(|e|source_waiting(&e))&&
        owner.current().is_ok()&&store.guard().is_ok();
    settle(poll,head.generation,result,check(&file).is_ok(),source_moved)
}
fn watch_owned(state:&Path,selected:&str,secret:&str,content:Option<&ContentSecret>,interval_seconds:u64,max_polls:u32,
    initial_pin:Option<ProfilePin>,between_polls:impl FnMut(u32)->Result<()>)->Result<serde_json::Value>{
    watch_owned_with_limit(state,selected,secret,content,interval_seconds,max_polls,DEFAULT_GENERATION,initial_pin,between_polls)
}
fn watch_owned_with_limit(state:&Path,selected:&str,secret:&str,content:Option<&ContentSecret>,interval_seconds:u64,max_polls:u32,limit:u64,
    initial_pin:Option<ProfilePin>,mut between_polls:impl FnMut(u32)->Result<()>)->Result<serde_json::Value>{
    watch_owned_bound(state,selected,secret,content,interval_seconds,max_polls,limit,initial_pin,between_polls,None)
}
fn watch_owned_bound(state:&Path,selected:&str,secret:&str,content:Option<&ContentSecret>,interval_seconds:u64,max_polls:u32,limit:u64,
    initial_pin:Option<ProfilePin>,mut between_polls:impl FnMut(u32)->Result<()>,family:Option<Arc<ManagedFamilyLease>>)->Result<serde_json::Value>{
    ensure!(path_allowed(selected)&&(DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit)&&(2..=300).contains(&interval_seconds)&&(1..=MAX_POLLS).contains(&max_polls),
        "V4 watch explicit selected interval/poll budget");
    let mut pinned=initial_pin;let mut events=Vec::new();
    for poll in 1..=max_polls{
        let observed=(||->Result<WatchEvent>{
            let(owner,key,codec)=open_owner_with_family(state,secret,family.clone())?;
            let(p,_)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
            ensure!(selected==p.selected,"V4 watch path not selected");
            let pin=ProfilePin::current(&owner)?;
            if pinned.as_ref().is_some_and(|old|old!=&pin){return Ok(event(poll,PollStatus::ProfileChangedHold,None))}
            if pinned.is_none(){pinned=Some(pin);}
            let material=content.map(ContentSecret::material).transpose()?;material_matches(p,material.as_ref())?;
            poll_owned(&owner,&key,&codec,selected,material.as_ref(),poll,limit,None)
        })();
        let observed=match observed{
            Ok(value)=>value,
            Err(error) if pinned.is_none()=>return Err(error), // no authenticated initial authority
            Err(_)=>event(poll,PollStatus::UnknownRetainedHold,None),
        };
        let terminal=observed.status.terminal();events.push(observed);
        if terminal{break}
        if poll<max_polls{between_polls(poll)?;} // real foreground periodic wait in CLI
    }
    let last=events.last().context("V4 watch no poll")?;let terminal_hold=last.status.terminal();
    let status=if terminal_hold{serde_json::to_value(last.status)?}else{serde_json::json!("poll_budget_complete")};
    let observed=events.iter().any(|event|!event.status.terminal());
    Ok(serde_json::json!({"mode":"managed_streaming_v4","status":status,"terminal_hold":terminal_hold,
        "generation":last.generation,"automatic_watch_requested":true,"automatic_sync":observed,
        "automatic_background":false,"watch_active":false,"generation_limit":limit,
        "interval_seconds":interval_seconds,"max_polls":max_polls,"polls":events.len(),"events":events,
        "explorer_badge_published":false}))
}
pub(crate) fn cli_watch(state:&Path,selected:&str,interval_seconds:u64,max_polls:u32,execute:bool)->Result<serde_json::Value>{
    cli_watch_with_limit(state,selected,interval_seconds,max_polls,DEFAULT_GENERATION,execute)
}
pub(crate) fn cli_watch_with_limit(state:&Path,selected:&str,interval_seconds:u64,max_polls:u32,limit:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&(DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit)&&(2..=300).contains(&interval_seconds)&&(1..=MAX_POLLS).contains(&max_polls),
        "V4 watch requires explicit execute and bounded interval/polls");
    let secret=master()?;
    // Only the authorized sealed profile decides whether a content key is
    // needed. Capture this first pin and require same profile when polling.
    let(owner,key,codec)=open_owner(state,&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
    ensure!(p.selected==selected,"V4 watch path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;
    let initial_pin=ProfilePin::current(&owner)?;
    drop(owner);drop(key);drop(codec);
    // Pin before releasing profile from CLI secret discovery; the first
    // poll must reopen this exact authority before touching selected source.
    watch_owned_with_limit(state,selected,&secret,content.as_ref(),interval_seconds,max_polls,limit,Some(initial_pin),
        |_|{std::thread::sleep(std::time::Duration::from_secs(interval_seconds));Ok(())})
}
pub(crate) fn cli_watch_registered(family:ManagedFamilyLease,selected:&str,interval_seconds:u64,max_polls:u32,limit:u64,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&(DEFAULT_GENERATION..=MAX_GENERATION).contains(&limit)&&(2..=300).contains(&interval_seconds)&&(1..=MAX_POLLS).contains(&max_polls),
        "V4 watch requires explicit execute and bounded interval/polls");
    let state=family.existing_layout()?;let family=Arc::new(family);
    let secret=master()?;
    // Only the authorized sealed profile decides whether a content key is
    // needed. Capture this first pin and require same profile when polling.
    let(owner,key,codec)=open_owner_registered(family.clone(),&secret)?;
    let(p,_)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
    ensure!(p.selected==selected,"V4 watch path not selected");
    let content=ContentSecret::load(p.transform.encrypt)?;
    let initial_pin=ProfilePin::current(&owner)?;
    drop(owner);drop(key);drop(codec);
    // Pin before releasing profile from CLI secret discovery; the first
    // poll must reopen this exact authority before touching selected source.
    watch_owned_bound(&state,selected,&secret,content.as_ref(),interval_seconds,max_polls,limit,Some(initial_pin),
        |_|{std::thread::sleep(std::time::Duration::from_secs(interval_seconds));Ok(())},Some(family))
}

pub(crate) fn cli_control_path_registered(family:ManagedFamilyLease)->Result<serde_json::Value>{control::cli_control_path_registered(family)}
pub(crate) fn cli_control_init_registered(family:ManagedFamilyLease,path:&Path,execute:bool)->Result<serde_json::Value>{control::cli_control_init_registered(family,path,execute)}
pub(crate) fn cli_control_request_registered(family:ManagedFamilyLease,path:&Path,action:&str,execute:bool)->Result<serde_json::Value>{control::cli_control_request_registered(family,path,action,execute)}
pub(crate) fn cli_control_status_registered(family:ManagedFamilyLease,path:&Path)->Result<serde_json::Value>{control::cli_control_status_registered(family,path)}
pub(crate) fn cli_control_rearm_review_registered(family:ManagedFamilyLease,path:&Path)->Result<serde_json::Value>{control::cli_control_rearm_review_registered(family,path)}
pub(crate) fn cli_control_rearm_first_registered(family:ManagedFamilyLease,path:&Path,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{control::cli_control_rearm_first_registered(family,path,terminal,catalog,baseline,execute)}
pub(crate) fn cli_control_rearm_later_review_registered(family:ManagedFamilyLease,path:&Path,generation:u64)->Result<serde_json::Value>{control::cli_control_rearm_later_review_registered(family,path,generation)}
pub(crate) fn cli_control_rearm_later_registered(family:ManagedFamilyLease,path:&Path,generation:u64,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{control::cli_control_rearm_later_registered(family,path,generation,terminal,catalog,baseline,execute)}
pub(crate) fn cli_watch_controlled_registered(family:ManagedFamilyLease,selected:&str,path:&Path,interval:u64,max_polls:u32,limit:u64,execute:bool)->Result<serde_json::Value>{control::cli_watch_controlled_registered(family,selected,path,interval,max_polls,limit,execute)}
pub(super) fn ensure_cold_output_disjoint(owner:&Owner,parent:&Path)->Result<()>{control::ensure_cold_output_disjoint(owner,parent)}
pub(super) fn ensure_uncontrolled_mutation(owner:&Owner)->Result<()>{control::ensure_uncontrolled_mutation(owner)}
pub(crate) fn cli_control_path(state:&Path)->Result<serde_json::Value>{control::cli_control_path(state)}
pub(crate) fn cli_control_init(state:&Path,path:&Path,execute:bool)->Result<serde_json::Value>{control::cli_control_init(state,path,execute)}
pub(crate) fn cli_control_request(state:&Path,path:&Path,action:&str,execute:bool)->Result<serde_json::Value>{control::cli_control_request(state,path,action,execute)}
pub(crate) fn cli_control_status(state:&Path,path:&Path)->Result<serde_json::Value>{control::cli_control_status(state,path)}
pub(crate) fn cli_control_rearm_review(state:&Path,path:&Path)->Result<serde_json::Value>{control::cli_control_rearm_review(state,path)}
pub(crate) fn cli_control_rearm_first(state:&Path,path:&Path,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{
    control::cli_control_rearm_first(state,path,terminal,catalog,baseline,execute)
}
pub(crate) fn cli_control_rearm_later_review(state:&Path,path:&Path,generation:u64)->Result<serde_json::Value>{
    control::cli_control_rearm_later_review(state,path,generation)
}
pub(crate) fn cli_control_rearm_later(state:&Path,path:&Path,generation:u64,terminal:&str,catalog:&str,baseline:&str,execute:bool)->Result<serde_json::Value>{
    control::cli_control_rearm_later(state,path,generation,terminal,catalog,baseline,execute)
}
pub(crate) fn cli_watch_controlled(state:&Path,selected:&str,path:&Path,interval:u64,max_polls:u32,limit:u64,execute:bool)->Result<serde_json::Value>{
    control::cli_watch_controlled(state,selected,path,interval,max_polls,limit,execute)
}
#[cfg(test)]
mod tests{
    use super::*;
    struct Fixture{
        _root:RootLease,w:PathBuf,s:PathBuf,r:PathBuf,o:PathBuf,source:PathBuf,initial:Vec<u8>,
    }
    const SECRET:&str="synthetic-owned-v4-watch-master";
    fn fixture()->Result<Fixture>{
        let base=std::env::temp_dir().canonicalize()?;
        let owned=base.join(format!("v4w-{}",&uuid::Uuid::new_v4().simple().to_string()[..12]));
        security::create_private(&owned)?;let root=RootLease::open(&owned)?;
        let w=owned.join("w");let s=owned.join("s");let r=owned.join("r");let o=owned.join("o");
        for p in [&w,&s,&o]{security::create_private(p)?;}
        let source=w.join("a.bin");let initial=vec![0x55;4*1024*1024+17];
        let mut f=security::open_move_locked(&source,true)?;
        f.write_all(&initial)?;f.sync_all()?;drop(f);
        let init=init_owned(&s,&w,&r,"a.bin","off",false,4194304,true,SECRET,None)?;
        assert_eq!(init["generation"],0);assert_eq!(init["automatic_sync"],false);
        Ok(Fixture{_root:root,w,s,r,o,source,initial})
    }
    fn file_id(path:&Path)->Result<String>{
        let f=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(path)?;
        security::locked_id(&f)
    }
    fn change_first_byte(path:&Path,value:u8,expected_id:&str)->Result<()>{
        let mut f=fs::OpenOptions::new().write(true).open(path)?;f.write_all(&[value])?;f.sync_all()?;drop(f);
        ensure!(file_id(path)?==expected_id,"fixture changed physical source");Ok(())
    }
    fn pin(f:&Fixture)->Result<ProfilePin>{
        let(owner,_,_)=open_owner(&f.s,SECRET)?;ProfilePin::current(&owner)
    }
    fn statuses(value:&serde_json::Value)->Result<Vec<&str>>{
        value["events"].as_array().context("fixture events")?.iter().map(|row|row["status"].as_str().context("event status")).collect()
    }
    #[test]
    fn managed_streaming_v4_watch_automatically_commits_first_second_and_holds_next_change()->Result<()>{
        let f=fixture()?;let original_id=file_id(&f.source)?;
        let pinned=pin(&f)?;let mut waits=Vec::new();
        // Same real watch loop as CLI, only replace the sleep with a controlled
        // owned fixture mutation; no global env, external timer, manual Put or
        // SyncNext call supplies the success path.
        let result=watch_owned(&f.s,"a.bin",SECRET,None,2,5,Some(pinned.clone()),|after|{
            waits.push(after);
            match after{
                1=>{}, // independently verified gen1 no-op, no new intent
                2=>change_first_byte(&f.source,0x7a,&original_id)?,
                3=>{}, // independently verified latest gen2 no-op
                4=>change_first_byte(&f.source,0x91,&original_id)?,
                _=>anyhow::bail!("unexpected fixture wait"),
            }Ok(())
        })?;
        assert_eq!(waits,vec![1,2,3,4]);assert_eq!(statuses(&result)?,vec!["committed_first","no_change","committed_second","no_change","generation_limit_hold"]);
        let events=result["events"].as_array().context("fixture automatic event list")?;
        assert_eq!(events.iter().map(|e|e["generation"].as_u64()).collect::<Vec<_>>(),vec![Some(1),Some(1),Some(2),Some(2),Some(2)]);
        assert_eq!(result["generation"],2);assert_eq!(result["terminal_hold"],true);
        assert_eq!(result["automatic_sync"],true);assert_eq!(result["automatic_background"],false);assert_eq!(result["watch_active"],false);
        assert_eq!(result["explorer_badge_published"],false);
        exact_names(&f.r.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002"])?;
        assert_eq!(pin(&f)?,pinned);
        assert!(with_current_layout_at_generation(&f.s,"a.bin",2,SECRET,None,|_,_|Ok(())).is_err());
        let mut expected=f.initial.clone();expected[0]=0x7a;fs::remove_file(&f.source)?;
        let(owner,key,codec)=open_owner(&f.s,SECRET)?;let out=f.o.join("latest.bin");
        assert_eq!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None)?["generation"],2);
        assert_eq!(fs::read(&out)?,expected);assert!(read_next_owned(&owner,&key,&codec,"a.bin",&out,None).is_err());
        f._root.verify()?;Ok(())
    }
    #[test]
    fn managed_streaming_v4_watch_missing_or_replaced_source_holds_without_mutation()->Result<()>{
        let f=fixture()?;let pinned=pin(&f)?;
        assert!(watch_owned(&f.s,"a.bin",SECRET,None,1,1,Some(pinned.clone()),|_|Ok(())).is_err());
        assert!(watch_owned(&f.s,"a.bin",SECRET,None,2,0,Some(pinned.clone()),|_|Ok(())).is_err());
        let mut stale=pinned.clone();stale.repository_id.push('x');
        let drift=watch_owned(&f.s,"a.bin",SECRET,None,2,3,Some(stale),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&drift)?,vec!["profile_changed_hold"]);assert_eq!(drift["terminal_hold"],true);
        assert_eq!(drift["automatic_sync"],false);
        exact_names(&f.r.join(DIRS[1]),&[])?;exact_names(&f.s.join(JOURNAL),&[])?;
        fs::remove_file(&f.source)?;
        let missing=watch_owned(&f.s,"a.bin",SECRET,None,2,3,Some(pinned.clone()),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&missing)?,vec!["source_missing_hold"]);assert_eq!(missing["generation"],0);
        assert_eq!(missing["automatic_sync"],false);assert_eq!(missing["automatic_watch_requested"],true);
        exact_names(&f.r.join(DIRS[0]),&[])?;exact_names(&f.r.join(DIRS[1]),&[])?;exact_names(&f.r.join(DIRS[2]),&[])?;
        exact_names(&f.s.join(JOURNAL),&[])?;
        // Explicit new watch of the same selected path in a still-empty
        // marker4 profile. This first generation captures the real new ID.
        let mut file=security::open_move_locked(&f.source,true)?;
        file.write_all(&f.initial)?;file.sync_all()?;drop(file);
        let result=watch_owned(&f.s,"a.bin",SECRET,None,2,1,Some(pinned.clone()),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&result)?,vec!["committed_first"]);assert_eq!(result["status"],"poll_budget_complete");
        assert_eq!(result["terminal_hold"],false);let old_head=fs::read(gen(&f.r.join(DIRS[1]),1))?;
        let old_id=file_id(&f.source)?;let saved=f.w.join("fixture-original.bin");fs::rename(&f.source,&saved)?;
        let mut file=security::open_move_locked(&f.source,true)?;
        file.write_all(&f.initial)?;file.sync_all()?;drop(file);assert_ne!(file_id(&f.source)?,old_id);
        let conflict=watch_owned(&f.s,"a.bin",SECRET,None,2,4,Some(pinned),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&conflict)?,vec!["source_identity_conflict"]);assert_eq!(conflict["generation"],1);
        assert_eq!(conflict["automatic_sync"],false);
        assert!(absent(&f.s.join(JOURNAL).join("next")).is_ok());
        exact_names(&f.r.join(DIRS[1]),&["generation-00000000000000000001"])?;
        assert_eq!(fs::read(gen(&f.r.join(DIRS[1]),1))?,old_head);
        assert_eq!(fs::read(&f.source)?,f.initial);assert_eq!(fs::read(&saved)?,f.initial);
        f._root.verify()?;Ok(())
    }
    #[test]
    fn managed_streaming_v4_watch_retained_next_attempt_holds_without_replay()->Result<()>{
        let f=fixture()?;let pinned=pin(&f)?;
        let result=watch_owned(&f.s,"a.bin",SECRET,None,2,1,Some(pinned.clone()),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&result)?,vec!["committed_first"]);
        let id=file_id(&f.source)?;change_first_byte(&f.source,0x6a,&id)?;
        // One separately authorized synthetic stopped next attempt, then a
        // fresh automatic watcher must *not* replay or call put/sync again.
        let(owner,key,codec)=open_owner(&f.s,SECRET)?;
        assert_eq!(sync_next_owned(&owner,&key,&codec,"a.bin",1,None,1)?["status"],"held_after_attempt");
        drop(owner);drop(key);drop(codec);
        let journal=f.s.join(JOURNAL).join("next");let pending=fs::read(journal.join("selected.pending"))?;
        let snapshot=|p:&Path|->Result<Vec<String>>{
            let mut v=fs::read_dir(p)?.map(|e|e?.file_name().into_string().map_err(|_|anyhow::anyhow!("fixture census"))).collect::<Result<Vec<_>>>()?;
            v.sort();Ok(v)
        };
        let before=(snapshot(&f.r.join(DIRS[0]))?,snapshot(&f.r.join(DIRS[1]))?,snapshot(&f.r.join(DIRS[2]))?,snapshot(&journal)?);
        let held=watch_owned(&f.s,"a.bin",SECRET,None,2,5,Some(pinned),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&held)?,vec!["unknown_retained_hold"]);assert!(held["generation"].is_null());
        assert_eq!(held["automatic_sync"],false);
        assert_eq!((snapshot(&f.r.join(DIRS[0]))?,snapshot(&f.r.join(DIRS[1]))?,snapshot(&f.r.join(DIRS[2]))?,snapshot(&journal)?),before);
        assert_eq!(fs::read(journal.join("selected.pending"))?,pending);
        assert!(absent(&gen(&f.r.join(DIRS[1]),2)).is_ok());assert!(absent(&journal.join("baseline.v4")).is_ok());
        f._root.verify()?;Ok(())
    }

    #[test]
    fn managed_streaming_v4_watch_opt_in_third_automatic_noop_and_limit()->Result<()>{
        let f=fixture()?;let id=file_id(&f.source)?;let pinned=pin(&f)?;
        let mut waits=Vec::new();let mut old1=None;let mut old2=None;
        let result=watch_owned_with_limit(&f.s,"a.bin",SECRET,None,2,7,3,Some(pinned.clone()),|after|{
            waits.push(after);
            match after{
                1=>{old1=Some(fs::read(gen(&f.r.join(DIRS[1]),1))?);},
                2=>change_first_byte(&f.source,0x7a,&id)?,
                3=>{old2=Some(fs::read(gen(&f.r.join(DIRS[1]),2))?);},
                4=>change_first_byte(&f.source,0x91,&id)?,
                5=>{}, // exact current gen3 no-op
                6=>change_first_byte(&f.source,0xa3,&id)?,
                _=>anyhow::bail!("unexpected V4 third fixture poll"),
            }Ok(())
        })?;
        assert_eq!(waits,vec![1,2,3,4,5,6]);
        assert_eq!(statuses(&result)?,vec!["committed_first","no_change","committed_second","no_change","committed_third","no_change","generation_limit_hold"]);
        assert_eq!(result["generation_limit"],3);assert_eq!(result["generation"],3);assert_eq!(result["terminal_hold"],true);
        assert_eq!(result["automatic_sync"],true);assert_eq!(result["automatic_background"],false);assert_eq!(result["explorer_badge_published"],false);
        assert_eq!(result["events"].as_array().context("third watch events")?.iter().map(|e|e["generation"].as_u64()).collect::<Vec<_>>(),
            vec![Some(1),Some(1),Some(2),Some(2),Some(3),Some(3),Some(3)]);
        exact_names(&f.r.join(DIRS[1]),&["generation-00000000000000000001","generation-00000000000000000002","generation-00000000000000000003"])?;
        assert_eq!(fs::read(gen(&f.r.join(DIRS[1]),1))?,old1.context("first retained head")?);
        assert_eq!(fs::read(gen(&f.r.join(DIRS[1]),2))?,old2.context("second retained head")?);
        assert_eq!(file_id(&f.source)?,id);assert_eq!(pin(&f)?,pinned);
        // Legacy/default callers never adopt a later format or use a stale
        // generation2 proof. Opt-in generation4 is not implemented.
        let old=watch_owned(&f.s,"a.bin",SECRET,None,2,1,Some(pinned.clone()),|_|anyhow::bail!("no wait"))?;
        assert_eq!(statuses(&old)?,vec!["unknown_retained_hold"]);
        assert!(watch_owned_with_limit(&f.s,"a.bin",SECRET,None,2,1,4,Some(pinned),|_|anyhow::bail!("no wait")).is_err());
        let mut expected=f.initial.clone();expected[0]=0x91;fs::remove_file(&f.source)?;
        let(owner,key,codec)=open_owner(&f.s,SECRET)?;let out=f.o.join("latest-third.bin");
        assert_eq!(read_third_owned(&owner,&key,&codec,"a.bin",&out,None)?["generation"],3);
        assert_eq!(fs::read(&out)?,expected);f._root.verify()?;Ok(())
    }
    #[test]
    fn managed_streaming_v4_watch_opt_in_retained_third_attempt_no_replay()->Result<()>{
        let f=fixture()?;let id=file_id(&f.source)?;let pinned=pin(&f)?;
        let result=watch_owned_with_limit(&f.s,"a.bin",SECRET,None,2,2,3,Some(pinned.clone()),|after|{
            ensure!(after==1,"fixture second poll");change_first_byte(&f.source,0x6a,&id)
        })?;
        assert_eq!(statuses(&result)?,vec!["committed_first","committed_second"]);change_first_byte(&f.source,0x7b,&id)?;
        // One synthetic lost result after the third catalog rename. The
        // watcher must never retry it or reinterpret generation2 as latest.
        let(owner,key,codec)=open_owner(&f.s,SECRET)?;
        assert_eq!(sync_third_owned(&owner,&key,&codec,"a.bin",2,None,2)?["status"],"held_after_attempt");
        drop(owner);drop(key);drop(codec);
        let journal=gen(&f.s.join(JOURNAL).join("chain"),3);
        let snapshot=|p:&Path|->Result<Vec<String>>{
            let mut v=fs::read_dir(p)?.map(|e|e?.file_name().into_string().map_err(|_|anyhow::anyhow!("fixture census"))).collect::<Result<Vec<_>>>()?;
            v.sort();Ok(v)
        };
        let old=(snapshot(&f.r.join(DIRS[0]))?,snapshot(&f.r.join(DIRS[1]))?,snapshot(&f.r.join(DIRS[2]))?,snapshot(&journal)?);
        let pending=fs::read(journal.join("selected.pending"))?;
        let catalog=fs::read(gen(&f.r.join(DIRS[1]),3))?;
        assert!(absent(&journal.join("baseline.v4")).is_ok());
        let held=watch_owned_with_limit(&f.s,"a.bin",SECRET,None,2,5,3,Some(pinned),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&held)?,vec!["unknown_retained_hold"]);assert!(held["generation"].is_null());assert_eq!(held["automatic_sync"],false);
        assert_eq!((snapshot(&f.r.join(DIRS[0]))?,snapshot(&f.r.join(DIRS[1]))?,snapshot(&f.r.join(DIRS[2]))?,snapshot(&journal)?),old);
        assert_eq!(fs::read(journal.join("selected.pending"))?,pending);assert_eq!(fs::read(gen(&f.r.join(DIRS[1]),3))?,catalog);
        assert!(absent(&journal.join("baseline.v4")).is_ok());
        let(owner,key,codec)=open_owner(&f.s,SECRET)?;let out=f.o.join("not-fallback.bin");
        assert!(read_third_owned(&owner,&key,&codec,"a.bin",&out,None).is_err());assert!(absent(&out).is_ok());
        f._root.verify()?;Ok(())
    }
}
