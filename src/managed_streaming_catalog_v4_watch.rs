//! Explicit foreground bounded automatic selected-file watch for the fresh
//! marker4 profile only. No OS background service, existing V1/V3 migration,
//! deletion propagation, replay, rename/adoption, generation3 or ID7 caller.
use super::*;
use super::super::successor::SecondOutcome;
const MAX_POLLS:u32=120;
const MAX_GENERATION:u64=2;
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
enum PollStatus{
    CommittedFirst,CommittedSecond,NoChange,
    SourceMissingHold,SourceIdentityConflict,SourceUnqualifiedHold,GenerationLimitHold,
    UnknownRetainedHold,ProfileChangedHold,
}
impl PollStatus{
    fn terminal(self)->bool{!matches!(self,Self::CommittedFirst|Self::CommittedSecond|Self::NoChange)}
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
fn poll_owned(owner:&Owner,key:&CatalogKey,codec:&LargeChunkManifestCodecV4,selected:&str,material:Option<&ContentKeyMaterial<'_>>,poll:u32)->Result<WatchEvent>{
    let(p,blob)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
    ensure!(path_allowed(selected)&&selected==p.selected,"V4 watch selected path differs");material_matches(p,material)?;
    // Same held repository writer for authentication, local observation and
    // any actual mutation. Never inspect/import an alternative profile.
    let store=FirstStore::open(&p.repository,p.public.binding.clone(),&p.public.repo_id,owner,&p.route,REVISION)?;
    let head=match store.inspect_watch_head(key,&p.route,REVISION,selected,&p.logical_id,&p.workspace_id,
        &p.state.join(JOURNAL),&p.state.join(SCRATCH),&blob.digest,material,||owner.current()){
        Ok(value)=>value,Err(_)=>return Ok(event(poll,PollStatus::UnknownRetainedHold,None))
    };
    let source=p.workspace.join(selected);
    match fs::symlink_metadata(&source){
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(event(poll,PollStatus::SourceMissingHold,Some(head.generation))),
        Err(_)=>return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation))),
        Ok(_)=>{}
    }
    let opened=(||->Result<File>{
        v4_resident_metadata(&security::ordinary(&source,false)?)?;
        ensure!(source.canonicalize()?==source,"V4 watch canonical source");
        let file=fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x00300000).open(&source)?;
        security::private_file_locked(&file)?;security::locked_path_matches(&file,&source)?;
        v4_resident_metadata(&file.metadata()?)?;Ok(file)
    })();
    let mut file=match opened{Ok(f)=>f,Err(_)=>return Ok(event(poll,PollStatus::SourceUnqualifiedHold,Some(head.generation)))};
    let id=security::locked_id(&file)?;let bytes=file.metadata()?.len();
    if head.source_id.as_deref().is_some_and(|old|old!=id){
        return Ok(event(poll,PollStatus::SourceIdentityConflict,Some(head.generation)))
    }
    ensure!(bytes<=LargeScaleLimits::standard_large().max_logical_bytes,"V4 watch source size bound");
    let check=|f:&File|->Result<()>{owner.current()?;store.guard()?;security::private_file_locked(f)?;security::locked_path_matches(f,&source)?;
        v4_resident_metadata(&security::ordinary(&source,false)?)?;let meta=f.metadata()?;v4_resident_metadata(&meta)?;
        ensure!(security::locked_id(f)?==id&&meta.len()==bytes,"V4 watch held selected source changed");Ok(())};
    check(&file)?;
    // First/second put routes independently full-hash the same held source;
    // do not repeat that whole read merely for scheduling. At the current
    // generation bound, differing extent is already a terminal limit; only
    // same-extent gen2 requires a content comparison before latest no-op.
    let digest=if head.generation==2&&head.logical_bytes==bytes{
        let mut h=blake3::Hasher::new();let mut buf=vec![0;64*1024];let mut left=bytes;
        while left>0{let n=left.min(buf.len() as u64) as usize;file.read_exact(&mut buf[..n])?;h.update(&buf[..n]);left-=n as u64;}
        ensure!(file.read(&mut [0])?==0,"V4 watch source EOF");check(&file)?;Some(h.finalize().to_hex().to_string())
    }else{None};
    // The outer no-write/no-delete held source remains live across all actual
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
        2=>{
            if head.logical_bytes!=bytes||head.logical_digest.as_deref()!=digest.as_deref(){
                // Current typed successor implementation is exactly bounded
                // 1→2. No implicit generation3 or stale first proof fallback;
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
        _=>event(poll,PollStatus::UnknownRetainedHold,None),
    };
    if check(&file).is_err(){return Ok(event(poll,PollStatus::UnknownRetainedHold,None))}
    Ok(result)
}
fn watch_owned(state:&Path,selected:&str,secret:&str,content:Option<&ContentSecret>,interval_seconds:u64,max_polls:u32,
    initial_pin:Option<ProfilePin>,mut between_polls:impl FnMut(u32)->Result<()>)->Result<serde_json::Value>{
    ensure!(path_allowed(selected)&&(2..=300).contains(&interval_seconds)&&(1..=MAX_POLLS).contains(&max_polls),
        "V4 watch explicit selected interval/poll budget");
    let mut pinned=initial_pin;let mut events=Vec::new();
    for poll in 1..=max_polls{
        let observed=(||->Result<WatchEvent>{
            let(owner,key,codec)=open_owner(state,secret)?;
            let(p,_)=owner.profile.as_ref().context("V4 watch authenticated profile")?;
            ensure!(selected==p.selected,"V4 watch path not selected");
            let pin=ProfilePin::current(&owner)?;
            if pinned.as_ref().is_some_and(|old|old!=&pin){return Ok(event(poll,PollStatus::ProfileChangedHold,None))}
            if pinned.is_none(){pinned=Some(pin);}
            let material=content.map(ContentSecret::material);material_matches(p,material.as_ref())?;
            poll_owned(&owner,&key,&codec,selected,material.as_ref(),poll)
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
        "automatic_background":false,"watch_active":false,"generation_limit":MAX_GENERATION,
        "interval_seconds":interval_seconds,"max_polls":max_polls,"polls":events.len(),"events":events,
        "explorer_badge_published":false}))
}
pub(crate) fn cli_watch(state:&Path,selected:&str,interval_seconds:u64,max_polls:u32,execute:bool)->Result<serde_json::Value>{
    ensure!(execute&&path_allowed(selected)&&(2..=300).contains(&interval_seconds)&&(1..=MAX_POLLS).contains(&max_polls),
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
    watch_owned(state,selected,&secret,content.as_ref(),interval_seconds,max_polls,Some(initial_pin),
        |_|{std::thread::sleep(std::time::Duration::from_secs(interval_seconds));Ok(())})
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
        let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&source)?;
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
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&f.source)?;
        file.write_all(&f.initial)?;file.sync_all()?;drop(file);
        let result=watch_owned(&f.s,"a.bin",SECRET,None,2,1,Some(pinned.clone()),|_|anyhow::bail!("must not wait"))?;
        assert_eq!(statuses(&result)?,vec!["committed_first"]);assert_eq!(result["status"],"poll_budget_complete");
        assert_eq!(result["terminal_hold"],false);let old_head=fs::read(gen(&f.r.join(DIRS[1]),1))?;
        let old_id=file_id(&f.source)?;let saved=f.w.join("fixture-original.bin");fs::rename(&f.source,&saved)?;
        let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&f.source)?;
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
}
