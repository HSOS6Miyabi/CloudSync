//! A Restic repository projected into a Windows Cloud Files workspace.
use cloudsync_store::remote_store::OpenStore;
use cloudsync_engine::{cloud::{self,ResticCloud},index::Index};
use cloudsync_base::{exclusions::Rules,model::{self,Workspace},observer::{Observer,Scan},snapshot_policy::{Pending,Policy}};
use cloudsync_store::remote_store::{Config,Store};
use crate::restic::{self,FileVersion,Reference,Session,SharedSession};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,OptionalExtension};
use std::{fs,path::Path,sync::{Arc,Mutex},time::{Duration,Instant}};

pub struct Mounted{
    w:Workspace,db:Index,config:Config,password:String,label:String,store:Store,
    registered_family:Option<cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>,
    pending_cloud_transition:Option<cloudsync_engine::processor_family_gate::RuntimeModeTransition>,
    session:SharedSession,provider:Option<ResticCloud>,repository:String,pause_hydration:cloudsync_engine::pause_hydration::Policy,startup_attach_deferred:std::sync::atomic::AtomicBool,
}
#[derive(serde::Serialize,serde::Deserialize)]
struct Head{snapshot:String,root:String,#[serde(default)]paths:Option<Vec<String>>}
// A qualified remote observation contains no authority to replay publication.
// Applying either variant can write a protection reference and local state.
enum ObservedRefresh{Pending(Head),New(Head)}
/// Pure persistent binding gate, deliberately separate from provider registration.
fn check_bound_trust(existing:bool,previous:Option<&str>,current:Option<(&str,bool)>)->Result<()>{
    if let Some((marker,_))=current{
        match previous{
            Some(prior)=>ensure!(existing&&prior==marker,"repository certificate trust has changed; explicit revalidation is required"),
            None=>ensure!(!existing,"legacy repository certificate trust requires explicit revalidation")
        }
    }else{
        ensure!(previous.is_none(),"repository certificate trust is no longer established");
    }
    Ok(())
}
#[cfg(test)]
#[test]
fn persistent_restic_trust_gate_never_adopts_legacy_or_changed_ca(){
    assert!(check_bound_trust(false,None,Some(("cs-trust-v1:a",true))).is_ok());
    assert!(check_bound_trust(true,Some("cs-trust-v1:a"),Some(("cs-trust-v1:a",true))).is_ok());
    assert!(check_bound_trust(true,None,Some(("cs-trust-v1:a",true))).is_err());
    assert!(check_bound_trust(true,None,Some(("cs-trust-v1:system",false))).is_err());
    assert!(check_bound_trust(true,Some("cs-trust-v1:a"),Some(("cs-trust-v1:b",true))).is_err());
    assert!(check_bound_trust(true,Some("cs-trust-v1:a"),None).is_err());
    assert!(check_bound_trust(false,Some("cs-trust-v1:a"),Some(("cs-trust-v1:a",true))).is_err());
    assert!(check_bound_trust(true,None,None).is_ok());
}
fn pending_attach_receipt(db:&rusqlite::Connection)->Result<bool>{
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key IN ('restic_refresh_pending','restic_publish_pending'))",[],|r|r.get(0))?)
}
fn refresh_pending(db:&rusqlite::Connection)->Result<bool>{
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='restic_refresh_pending')",[],|r|r.get(0))?)
}
fn clear_detached_metadata(db:&rusqlite::Connection)->Result<()>{
    db.execute_batch("DELETE FROM meta WHERE key IN('restic_head','restic_refresh_pending','restic_publish_pending','restic_binding','restic_ca_trust','restic_availability_deferred','backup_rules','ntfs_usn_cursor');")?;
    Ok(())
}
#[cfg(test)]
#[test]
fn restic_pending_first_attach_and_detach_binding_are_transactional(){
    let mut db=rusqlite::Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        INSERT INTO meta VALUES('restic_binding','fixture'),('restic_ca_trust','cs-trust-v1:a'),
        ('restic_availability_deferred','1'),('unrelated','kept');").unwrap();
    assert!(!pending_attach_receipt(&db).unwrap());
    // An interrupted first attach does not yet have a restic_head.
    for key in ["restic_refresh_pending","restic_publish_pending"]{
        db.execute("INSERT INTO meta VALUES(?1,'receipt')",[key]).unwrap();
        assert!(pending_attach_receipt(&db).unwrap());
        assert_eq!(refresh_pending(&db).unwrap(),key=="restic_refresh_pending");
        let tx=db.transaction().unwrap();
        clear_detached_metadata(&tx).unwrap();
        assert!(!pending_attach_receipt(&tx).unwrap());
        tx.rollback().unwrap();
        assert!(pending_attach_receipt(&db).unwrap());
        db.execute("DELETE FROM meta WHERE key=?1",[key]).unwrap();
    }
    let read=|db:&rusqlite::Connection,key:&str|db.query_row("SELECT value FROM meta WHERE key=?1",[key],|r|r.get::<_,String>(0)).optional().unwrap();
    assert_eq!(read(&db,"restic_binding").as_deref(),Some("fixture"));
    assert_eq!(read(&db,"restic_ca_trust").as_deref(),Some("cs-trust-v1:a"));
    let tx=db.transaction().unwrap();
    clear_detached_metadata(&tx).unwrap();
    tx.commit().unwrap();
    assert!(!restic_availability_deferred(&db).unwrap());
    assert_eq!(read(&db,"unrelated").as_deref(),Some("kept"));
    assert!(read(&db,"restic_binding").is_none());
    assert!(read(&db,"restic_ca_trust").is_none());
    check_bound_trust(false,read(&db,"restic_ca_trust").as_deref(),Some(("cs-trust-v1:a",true))).unwrap();
}
fn restic_availability_deferred(db:&rusqlite::Connection)->Result<bool>{
    let value:Option<String>=db.query_row("SELECT value FROM meta WHERE key='restic_availability_deferred'",[],|r|r.get(0)).optional()?;
    match value { None=>Ok(false), Some(value)=>{ensure!(value=="1","invalid deferred availability marker");Ok(true)} }
}
fn mark_restic_availability_deferred(db:&rusqlite::Connection)->Result<()>{
    let tx=db.unchecked_transaction()?;
    if !restic_availability_deferred(&tx)?{
        ensure!(tx.execute("INSERT INTO meta(key,value) VALUES('restic_availability_deferred','1')",[])? == 1,"deferred availability marker not saved");
    }
    ensure!(restic_availability_deferred(&tx)?,"deferred availability marker missing");
    tx.commit()?;Ok(())
}
fn acknowledge_restic_availability(db:&rusqlite::Connection)->Result<()>{
    let tx=db.unchecked_transaction()?;
    ensure!(restic_availability_deferred(&tx)?,"deferred availability marker missing");
    ensure!(tx.execute("DELETE FROM meta WHERE key='restic_availability_deferred' AND value='1'",[])? == 1,"deferred availability marker changed");
    tx.commit()?;Ok(())
}
#[cfg(test)]
#[test]
fn restic_deferred_availability_is_durable_and_unknown_holds(){
    let temp=tempfile::tempdir().unwrap();
    let path=temp.path().join("synthetic-availability.sqlite");
    let db=rusqlite::Connection::open(&path).unwrap();
    db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); INSERT INTO meta VALUES('unrelated','retained bytes')").unwrap();
    assert!(!restic_availability_deferred(&db).unwrap());
    mark_restic_availability_deferred(&db).unwrap();
    mark_restic_availability_deferred(&db).unwrap();
    drop(db);
    let db=rusqlite::Connection::open(&path).unwrap();
    assert!(restic_availability_deferred(&db).unwrap());
    drop(db);
    let db=rusqlite::Connection::open(&path).unwrap();
    assert!(restic_availability_deferred(&db).unwrap());
    db.execute("UPDATE meta SET value='unknown' WHERE key='restic_availability_deferred'",[]).unwrap();
    assert!(restic_availability_deferred(&db).is_err());
    assert!(mark_restic_availability_deferred(&db).is_err());
    assert!(acknowledge_restic_availability(&db).is_err());
    let value:String=db.query_row("SELECT value FROM meta WHERE key='restic_availability_deferred'",[],|r|r.get(0)).unwrap();
    assert_eq!(value,"unknown");
    db.execute("UPDATE meta SET value='1' WHERE key='restic_availability_deferred'",[]).unwrap();
    acknowledge_restic_availability(&db).unwrap();
    drop(db);
    let db=rusqlite::Connection::open(&path).unwrap();
    assert!(!restic_availability_deferred(&db).unwrap());
    let other:String=db.query_row("SELECT value FROM meta WHERE key='unrelated'",[],|r|r.get(0)).unwrap();
    assert_eq!(other.as_bytes(),b"retained bytes");
}

impl Mounted{
    pub fn open(root:&Path,state:&Path,config:&Config,password:&str,label:&str)->Result<Self>{
        Self::open_with_pause_hydration(root,state,config,password,label,cloudsync_engine::pause_hydration::Policy::Allow)
    }
    pub fn open_with_pause_hydration(root:&Path,state:&Path,config:&Config,password:&str,label:&str,pause_hydration:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
    crate::restic::require_restic_password(config,password)?;
        ensure!(!label.is_empty()&&label.len()<=256,"invalid workspace label");
        let w=Workspace::open(root,state)?;
        Self::open_workspace(w,config,password,label,pause_hydration,None,None)
    }
    pub fn open_registered(route:crate::restic::RegisteredWorkspaceRoute,config:&Config,password:&str,label:&str,pause_hydration:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        crate::restic::require_restic_password(config,password)?;
        ensure!(!label.is_empty()&&label.len()<=256,"invalid workspace label");
        let (w,verified)=route.open_verified(config,password)?;
        Self::open_workspace(w,config,password,label,pause_hydration,Some(verified),None)
    }
    pub fn open_registered_mount_transition(route:crate::restic::RegisteredWorkspaceRoute,config:&Config,password:&str,label:&str,pause_hydration:cloudsync_engine::pause_hydration::Policy)->Result<Self>{
        crate::restic::require_restic_password(config,password)?;
        ensure!(!label.is_empty()&&label.len()<=256,"invalid workspace label");
        let (w,verified,pending)=route.open_mount_transition(config,password)?;
        Self::open_workspace(w,config,password,label,pause_hydration,Some(verified),Some(pending))
    }
    pub fn complete_cloud_mode_transition(&mut self)->Result<()>{
        if let Some(pending)=self.pending_cloud_transition.take(){
            ensure!(self.provider.is_some()&&!self.startup_attach_deferred.load(std::sync::atomic::Ordering::Relaxed),
                "Restic provider transition not fully attached; retain prior registration");
            let verified=self.registered_family.as_ref().context("Restic family transition owner unavailable")?;
            pending.commit(&self.w,verified,&self.config)?;
        }
        Ok(())
    }
    fn open_workspace(w:Workspace,config:&Config,password:&str,label:&str,pause_hydration:cloudsync_engine::pause_hydration::Policy,
        registered_family:Option<cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>,
        pending_cloud_transition:Option<cloudsync_engine::processor_family_gate::RuntimeModeTransition>)->Result<Self>{
        let store=config.open()?;store.check_disjoint(&w.root,&w.state)?;
        let db=Index::open(&w.state.join("restic-workspace.db"),&w.root)?;
        let previous_binding:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='restic_binding'",[],|r|r.get(0)).optional()?;
        let previous_trust:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='restic_ca_trust'",[],|r|r.get(0)).optional()?;
        let trust=store.tls_trust_binding();
        check_bound_trust(previous_binding.is_some(),previous_trust.as_deref(),trust)?;
        // The bound trust gate runs before credentials are sent or locks acquired.
        let session=Session::open_on_store(config,store.clone(),password,Some(&w.state.join("restic-cache")))?;
        let repository=session.repository_id();
        let session=Arc::new(Mutex::new(session));
        db.db.execute_batch("
            CREATE TABLE IF NOT EXISTS restic_files(path TEXT PRIMARY KEY,folded TEXT UNIQUE NOT NULL,kind TEXT NOT NULL,reference TEXT) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS restic_stage(path TEXT PRIMARY KEY,folded TEXT UNIQUE NOT NULL,kind TEXT NOT NULL,version TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS restic_pins(snapshot TEXT PRIMARY KEY) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS restic_excluded(path TEXT PRIMARY KEY) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS restic_remove(path TEXT PRIMARY KEY) WITHOUT ROWID;
        ")?;
        db.db.execute_batch("CREATE TABLE IF NOT EXISTS restic_statistics(id INTEGER PRIMARY KEY CHECK(id=1),files INTEGER NOT NULL,bytes INTEGER NOT NULL);
            INSERT OR IGNORE INTO restic_statistics SELECT 1,(SELECT COUNT(*) FROM restic_files WHERE kind='file'),(SELECT COALESCE(SUM(CAST(json_extract(reference,'$.size') AS INTEGER)),0) FROM restic_files WHERE kind='file') WHERE NOT EXISTS(SELECT 1 FROM restic_statistics WHERE id=1);
            CREATE TRIGGER IF NOT EXISTS restic_count_insert AFTER INSERT ON restic_files WHEN NEW.kind='file' BEGIN
                UPDATE restic_statistics SET files=files+1,bytes=bytes+CAST(json_extract(NEW.reference,'$.size') AS INTEGER) WHERE id=1;END;
            CREATE TRIGGER IF NOT EXISTS restic_count_delete AFTER DELETE ON restic_files WHEN OLD.kind='file' BEGIN
                UPDATE restic_statistics SET files=files-1,bytes=bytes-CAST(json_extract(OLD.reference,'$.size') AS INTEGER) WHERE id=1;END;
            CREATE TRIGGER IF NOT EXISTS restic_count_update AFTER UPDATE ON restic_files BEGIN
                UPDATE restic_statistics SET files=files+(NEW.kind='file')-(OLD.kind='file'),
                bytes=bytes+CASE WHEN NEW.kind='file' THEN CAST(json_extract(NEW.reference,'$.size') AS INTEGER) ELSE 0 END-CASE WHEN OLD.kind='file' THEN CAST(json_extract(OLD.reference,'$.size') AS INTEGER) ELSE 0 END WHERE id=1;END;")?;
        cloudsync_engine::backup_changes::initialize(&db)?;
        restic::persist_mounted_repository_binding(&db,&repository,label,trust,previous_binding.as_deref())?;
        let initial=cloudsync_engine::pause_hydration::Controller::initial(pause_hydration,&w.state)?;
        let provider=ResticCloud::start_with_pause_hydration(&w.root,session.clone(),initial)?;
        Ok(Self{w,db,config:config.clone(),password:password.into(),label:label.into(),store,session,provider:Some(provider),repository,pause_hydration,registered_family,pending_cloud_transition,startup_attach_deferred:std::sync::atomic::AtomicBool::new(false)})
    }
    #[cfg(windows)]
    fn audit_pending_restic_root(&self,rules:&Rules,scheduler:&mut cloud::PendingAuditScheduler,force:bool)->cloud::PendingAuditOutcome{
        let mut outcome=cloud::PendingAuditOutcome::default();
        let now=Instant::now();
        if !force&&!scheduler.should_run(now){return outcome;}
        if !cloud::owned_root(&self.w.root).unwrap_or(false)||cloud::root_or_selected_pending(&self.w.root,&[]).is_none(){
            scheduler.record_clean(now);
            return outcome;
        }
        outcome.pending_detected=true;
        let walk=cloud::pending_walk::collect(&self.w.root,4096,|rel|rules.excludes(rel),cloud::pending_audit_directory);
        if !walk.complete{outcome.needs_resync=true;}
        let mut dirs_to_settle=Vec::new();let mut blocked=std::collections::BTreeSet::new();
        for item in &walk.items{
                let rel=item.rel.clone();let path=item.path.clone();let meta=&item.metadata;
                if item.excluded{
                    if cloud::probe_pending_status(&path,false).is_pending(){
                        cloudsync_base::platform::publish_file_feedback(&path,cloudsync_base::platform::FileFeedback::Excluded);
                        outcome.healed_excluded=outcome.healed_excluded.saturating_add(1);
                    }
                    continue;
                }
                if meta.is_dir(){let key=model::file_key(&path,meta);if key.is_empty(){outcome.needs_resync=true;cloud::pending_walk::block_ancestors(&rel,&mut blocked);}else{dirs_to_settle.push((rel,path,key));}continue;}
                if !meta.is_file()||!cloud::probe_pending_status(&path,false).is_pending(){continue;}
                let row:Option<(String,Option<String>)>=self.db.db.query_row("SELECT kind,reference FROM restic_files WHERE path=?1",[&rel],|r|Ok((r.get(0)?,r.get(1)?))).ok();
                let healed=match row{
                    Some((k,Some(raw))) if k=="file"=>{
                        if let Ok(reference)=serde_json::from_str::<crate::restic::Reference>(&raw){
                            if cloud::is_placeholder(&path){
                                let physical=model::file_key(&path,meta);
                                cloud::restic_placeholder(&path).ok().flatten().is_some_and(|info|
                                    info.clean&&!physical.is_empty()&&cloud::pending_proof::restic_current(&info.reference,&reference,meta.len())
                                    &&std::fs::symlink_metadata(&path).ok().is_some_and(|m|model::file_key(&path,&m)==physical)
                                    &&cloud::restic_placeholder(&path).ok().flatten().is_some_and(|now|now.clean&&now.reference==info.reference)
                                    &&cloud::owned_root(&self.w.root).unwrap_or(false)&&cloud::refresh_verified_item(&path))
                            }else{matches!(self.provider().mark(&path,&reference),Ok(true))}
                        }else{false}
                    }
                    _=>false,
                };
                if healed{
                    outcome.healed_files=outcome.healed_files.saturating_add(1);
                }else{
                    outcome.needs_resync=true;
                    cloud::pending_walk::block_ancestors(&rel,&mut blocked);
                }
        }
        dirs_to_settle.sort_by(|a,b|b.0.matches('/').count().cmp(&a.0.matches('/').count()));
        for (rel_dir,abs_dir,key) in dirs_to_settle{
            if !walk.directory_settle_allowed(&rel_dir,&blocked){continue;}
            if self.provider().directories.force_settle(&rel_dir,&abs_dir,&key).is_ok(){
                outcome.healed_dirs=outcome.healed_dirs.saturating_add(1);
            }else{outcome.needs_resync=true;cloud::pending_walk::block_ancestors(&rel_dir,&mut blocked);}
        }
        if let Some(remaining)=cloud::root_or_selected_pending(&self.w.root,&[]){
            outcome.remaining_pending=remaining.into_iter().map(|_|".".to_owned()).collect();
            scheduler.record_unresolved(now);
        }else if outcome.needs_resync||!walk.complete{
            scheduler.record_unresolved(now);
        }else{
            scheduler.record_healed(now);
        }
        cloud::emit_pending_audit_notice("restic",&outcome);
        outcome
    }
    fn provider(&self)->&ResticCloud{self.provider.as_ref().expect("repository provider connected")}
    fn head(&self)->Result<Option<Head>>{
        let s:Option<String>=self.db.db.query_row("SELECT value FROM meta WHERE key='restic_head'",[],|r|r.get(0)).optional()?;
        Ok(s.map(|v|serde_json::from_str(&v)).transpose()?)
    }
    fn refresh_session(&self)->Result<()>{
        let next=Session::reopen(&self.session,&self.config,Some(&self.w.state.join("restic-cache")))?;
        ensure!(next.repository_id()==self.repository,"repository replaced");
        let old={
            let mut current=self.session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
            std::mem::replace(&mut *current,next)
        };
        drop(old); // Never wait for lock cleanup while holding the session.
        Ok(())
    }
    fn protect(&self,snapshot:&str)->Result<()>{
        ensure!(model::valid_hash(snapshot),"invalid snapshot ID");
        self.db.db.execute("INSERT OR IGNORE INTO restic_pins VALUES(?1)",[snapshot])?;
        let ids=self.db.db.prepare("SELECT snapshot FROM restic_pins ORDER BY snapshot")?.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        let bytes=serde_json::to_vec(&serde_json::json!({"version":1,"repository":self.repository,"workspace":self.db.epoch()?,"snapshots":ids}))?;
        self.store.put_bytes(&format!("cloudsync/refs/{}.json",self.db.epoch()?),&bytes)
    }
    fn compact_protection(&self)->Result<()>{
        let Ok(before)=cloudsync_engine::journal::capture(&self.w.root)else{return Ok(())};
        let mut snapshots=std::collections::BTreeSet::new();
        if let Some(head)=self.head()?{snapshots.insert(head.snapshot);}
        for key in ["restic_refresh_pending","restic_publish_pending"]{
            if let Some(raw)=self.db.db.query_row("SELECT value FROM meta WHERE key=?1",[key],|r|r.get::<_,String>(0)).optional()?{
                let head:Head=serde_json::from_str(&raw)?;
                snapshots.insert(head.snapshot);
            }
        }
        for item in walkdir::WalkDir::new(&self.w.root).min_depth(1).into_iter().filter_entry(|d|!d.file_name().to_string_lossy().eq_ignore_ascii_case(model::WORK)){
            let item=item?;
            if item.file_type().is_dir()||item.file_type().is_symlink(){continue}
            if let Some(info)=cloud::restic_placeholder(item.path())?{
                ensure!(info.reference.repository==self.repository,"foreign repository placeholder");
                snapshots.insert(info.reference.snapshot);
            }
        }
        // Excluded remote versions remain protected even after the local
        // placeholder is converted to an ordinary file or omitted from backup.
        let rules=Rules::read(&self.w.state)?;
        let _shell_results=rules.publish_shell_scope(&self.w.state,None);
        let mut q=self.db.db.prepare("SELECT path,reference FROM restic_files WHERE kind='file' AND reference IS NOT NULL")?;
        let mut rows=q.query([])?;
        while let Some(row)=rows.next()?{
            let path:String=row.get(0)?;
            if rules.excludes(&path){
                let raw:String=row.get(1)?;let r:Reference=serde_json::from_str(&raw)?;
                ensure!(r.repository==self.repository,"foreign excluded reference");
                snapshots.insert(r.snapshot);
            }
        }
        drop(rows);drop(q);
        if cloudsync_engine::journal::capture(&self.w.root).ok().as_ref()!=Some(&before){return Ok(())}
        let t=self.db.db.unchecked_transaction()?;
        t.execute("DELETE FROM restic_pins",[])?;
        {
            let mut ins=t.prepare_cached("INSERT INTO restic_pins VALUES(?1)")?;
            for id in &snapshots{ins.execute([id])?;}
        }
        let bytes=serde_json::to_vec(&serde_json::json!({"version":1,"repository":self.repository,"workspace":self.db.epoch()?,"snapshots":snapshots}))?;
        self.store.put_bytes(&format!("cloudsync/refs/{}.json",self.db.epoch()?),&bytes)?;
        t.commit()?;Ok(())
    }
    fn stage(&self,head:&Head)->Result<()>{
        self.w.verify()?;
        let t=self.db.db.unchecked_transaction()?;
        t.execute_batch("DELETE FROM restic_stage;DELETE FROM restic_remove;")?;
        {
            let session=self.session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
            let mut insert=t.prepare_cached("INSERT INTO restic_stage VALUES(?1,?2,?3,?4) ON CONFLICT(path) DO NOTHING")?;
            let prefix=if head.root.is_empty(){String::new()}else{format!("{}/",head.root)};
            let mut visit=|version:FileVersion|->Result<()>{
                let path=version.path.strip_prefix(&prefix).context("snapshot item outside selected directory")?;
                ensure!(model::valid_path(path)&&matches!(version.kind.as_str(),"dir"|"file"),"unsupported repository entry {path}");
                insert.execute(params![path,path.to_lowercase(),version.kind,serde_json::to_string(&version)?])?;
                Ok(())
            };
            if let Some(paths)=&head.paths{
                let mut ancestors=std::collections::BTreeSet::new();
                for path in paths{
                    ensure!(model::valid_path(path),"invalid changed repository path");
                    for (end,_) in path.match_indices('/') {ancestors.insert(path[..end].to_owned());}
                    let full=format!("{prefix}{path}");
                    if let Some(entry)=session.entry_version(&head.snapshot,&full)?{
                        let directory=entry.kind=="dir";visit(entry)?;
                        if directory{session.tree(&head.snapshot,&full,&mut visit)?;}
                    }
                }
                for path in ancestors{
                    if let Some(entry)=session.entry_version(&head.snapshot,&format!("{prefix}{path}"))?{visit(entry)?;}
                }
            }else{session.tree(&head.snapshot,&head.root,&mut visit)?;}
        }
        if let Some(paths)=&head.paths{
            let mut ins=t.prepare_cached("INSERT OR IGNORE INTO restic_remove SELECT path FROM restic_files f WHERE (path=?1 OR (path>=?2 AND path<?3)) AND NOT EXISTS(SELECT 1 FROM restic_stage s WHERE s.path=f.path)")?;
            for path in paths{
                ins.execute(params![path,format!("{path}/"),format!("{path}0")])?;
            }
        }else{t.execute("INSERT INTO restic_remove SELECT path FROM restic_files f WHERE NOT EXISTS(SELECT 1 FROM restic_stage s WHERE s.path=f.path)",[])?;}
        t.commit()?;self.protect(&head.snapshot)
    }
    fn remember_in(db:&rusqlite::Connection,p:&str,kind:&str,r:Option<&Reference>)->Result<()>{
        db.prepare_cached("INSERT INTO restic_files VALUES(?1,?2,?3,?4) ON CONFLICT(path) DO UPDATE SET kind=excluded.kind,reference=excluded.reference")?
            .execute(params![p,p.to_lowercase(),kind,r.map(serde_json::to_string).transpose()?])?;Ok(())
    }
    // Only publish a conflict against the object observed during reconciliation.
    // A replaced name, symlink or unregistered workspace has no status owner.
    fn conflict(&self,path:&Path,key:&str,message:String)->anyhow::Error{
        if self.provider.is_some() && !key.is_empty() && self.w.verify().is_ok()
            && cloud::owned_root(&self.w.root).unwrap_or(false)
            && fs::symlink_metadata(path).is_ok_and(|m|!m.file_type().is_symlink() && model::file_key(path,&m)==key){
            cloudsync_base::platform::publish_file_feedback(path,cloudsync_base::platform::FileFeedback::Conflict);
            cloudsync_base::platform::refresh_file(path);
        }
        anyhow::anyhow!(message)
    }
    /// Reconcile a complete staged namespace. Existing unverified data is
    /// never replaced. A conflict leaves the prior head and files recoverable.
    fn apply(&self,head:&Head,adopt:bool)->Result<()>{
        let rules=Rules::read(&self.w.state)?;
        let _shell_results=rules.publish_shell_scope(&self.w.state,None);
        let emit_activities=adopt||self.head()?.is_some();
        let activity_now=||std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        let mut directories=std::collections::BTreeMap::<String,String>::new();
        // Stage enumeration is parent first. An intentionally deferred local
        // edit must not be hidden by marking its ancestors as synchronized.
        let defer=|dirs:&mut std::collections::BTreeMap<String,String>,name:&str|{
            for (end,_) in name.match_indices('/') { dirs.remove(&name[..end]); }
        };
        let mut after=String::new();
        loop{
            let rows=self.db.db.prepare_cached("SELECT path,kind,version FROM restic_stage WHERE path>?1 ORDER BY path LIMIT 512")?
                .query_map([&after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            if rows.is_empty(){break}
            // Batch metadata writes per 512-item page inside one SQLite
            // transaction (eliminating per-row synchronous=FULL fsyncs) while
            // committing already-applied items before returning any error.
            let t=self.db.db.unchecked_transaction()?;
            let mut page_err:Option<anyhow::Error>=None;
            for(p,kind,raw)in rows{
                after=p.clone();
                let step=(||->Result<()>{
                    if rules.excludes(&p){
                        defer(&mut directories,&p);
                        // Remember the remote entry without projecting or changing
                        // it locally; retention must preserve its snapshot.
                        if kind=="file"{let v:FileVersion=serde_json::from_str(&raw)?;let r=Reference::from_version(&self.repository,&v)?;Self::remember_in(&t,&p,"file",Some(&r))?;}
                        else{Self::remember_in(&t,&p,"dir",None)?;}
                        t.prepare_cached("INSERT OR IGNORE INTO restic_excluded VALUES(?1)")?.execute([&p])?;
                        return Ok(());
                    }
                    let target=self.w.path(&p)?;
                    let old:Option<(String,Option<String>)>=t.prepare_cached("SELECT kind,reference FROM restic_files WHERE path=?1")?.query_row([&p],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
                    let m=match fs::symlink_metadata(&target){Ok(m)=>Some(m),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>None,Err(e)=>return Err(e.into())};
                    if kind=="dir"{
                        let observed=if let Some(m)=m{
                            if !m.is_dir()||m.file_type().is_symlink(){
                                return Err(self.conflict(&target,&model::file_key(&target,&m),format!("directory conflict: {p}")))
                            }
                            Some(m)
                        }else if !adopt&&old.is_none(){
                            fs::create_dir_all(&target)?;
                            Some(fs::symlink_metadata(&target)?)
                        }else if !adopt{anyhow::bail!("directory removed locally: {p}")}
                        else{defer(&mut directories,&p);None};
                        if let Some(m)=observed.filter(|m|m.is_dir()&&!m.file_type().is_symlink()&&!rules.excludes(&p)){
                            directories.insert(p.clone(),model::file_key(&target,&m));
                        }
                        Self::remember_in(&t,&p,"dir",None)?;
                        if emit_activities&&old.is_none(){
                            cloudsync_base::sync_protocol::emit_activity(&p,if adopt{"uploaded"}else{"downloaded"},cloudsync_base::sync_protocol::ItemKind::Dir,0,activity_now());
                        }
                        return Ok(());
                    }
                    let v:FileVersion=serde_json::from_str(&raw)?;
                    let next=Reference::from_version(&self.repository,&v)?;
                    let previous=old.as_ref().and_then(|(_,r)|r.as_deref()).map(serde_json::from_str::<Reference>).transpose()?;
                    if let Some(m)=m{
                        let key=model::file_key(&target,&m);
                        if !m.is_file()||m.file_type().is_symlink(){
                            return Err(self.conflict(&target,&key,format!("file type conflict: {p}")))
                        }
                        if let Some(info)=cloud::restic_placeholder(&target)?{
                            ensure!(info.reference.repository==self.repository,"foreign repository file: {p}");
                            if info.clean&&info.reference.content_id==next.content_id&&info.reference.size==next.size{
                                self.provider().update(&target,&info.reference,&next)?;
                            }else if !adopt&&info.clean&&previous.as_ref()==Some(&info.reference){
                                self.provider().update(&target,&info.reference,&next)?;
                            }else if !adopt&&previous.as_ref().is_some_and(|r|r.content_id==next.content_id){
                                // The local edit will be included in the next snapshot.
                                defer(&mut directories,&p);return Ok(());
                            }else if !self.provider().mark(&target,&next)?{
                                if adopt{defer(&mut directories,&p);return Ok(());}
                                return Err(self.conflict(&target,&key,format!("local and repository versions differ: {p}")))
                            }
                        }else if !self.provider().mark(&target,&next)?{
                            if adopt||previous.as_ref().is_some_and(|r|r.content_id==next.content_id){defer(&mut directories,&p);return Ok(());}
                            return Err(self.conflict(&target,&key,format!("local and repository versions differ: {p}")))
                        }
                        Self::remember_in(&t,&p,"file",Some(&next))?;
                        if emit_activities&&previous.as_ref().is_none_or(|r|r.content_id!=next.content_id||r.size!=next.size){
                            cloudsync_base::sync_protocol::emit_activity(&p,if adopt{"uploaded"}else{cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED},cloudsync_base::sync_protocol::ItemKind::File,next.size,activity_now());
                        }
                    }else if adopt{
                        // The file was removed after the snapshot. Never recreate it
                        // during local publication.
                        defer(&mut directories,&p);return Ok(());
                    }else if previous.is_some(){
                        defer(&mut directories,&p);
                        ensure!(previous.as_ref().is_some_and(|r|r.content_id==next.content_id),"local deletion conflicts with remote edit: {p}");
                    }else{
                        self.provider().create(&target,&next,v.modified)?;
                        Self::remember_in(&t,&p,"file",Some(&next))?;
                        if emit_activities{
                            cloudsync_base::sync_protocol::emit_activity(&p,cloudsync_base::sync_protocol::CLOUD_ENTRY_SYNCED,cloudsync_base::sync_protocol::ItemKind::File,next.size,activity_now());
                        }
                    }
                    Ok(())
                })();
                if let Err(err)=step{page_err=Some(err);break;}
            }
            t.commit()?;
            if let Some(err)=page_err{return Err(err);}
        }
        // Remove only unmodified placeholders known to this workspace. An
        // excluded or ordinary local file is never removed by remote refresh.
        let mut before=String::from("\u{10ffff}");
        loop{
            let rows=self.db.db.prepare_cached("SELECT f.path,f.kind,f.reference FROM restic_remove r JOIN restic_files f ON f.path=r.path WHERE r.path<?1 ORDER BY r.path DESC LIMIT 512")?
                .query_map([&before],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            if rows.is_empty(){break}
            let t=self.db.db.unchecked_transaction()?;
            let mut page_err:Option<anyhow::Error>=None;
            for(p,kind,r)in rows{
                before=p.clone();
                let step=(||->Result<()>{
                    if rules.excludes(&p)||rules.intersects(&p){
                        defer(&mut directories,&p);
                        if !adopt&&rules.excludes(&p){
                            t.prepare_cached("DELETE FROM restic_excluded WHERE path=?1")?.execute([&p])?;
                            t.prepare_cached("DELETE FROM restic_files WHERE path=?1")?.execute([&p])?;
                        }
                        return Ok(());
                    }
                    let removed_size=if kind=="file"{
                        r.as_deref().and_then(|raw|serde_json::from_str::<Reference>(raw).ok()).map(|v|v.size).unwrap_or(0)
                    }else{0};
                    let target=self.w.path(&p)?;
                    if target.exists()&&!adopt{
                        if kind=="dir"{
                            if fs::read_dir(&target)?.next().is_none(){fs::remove_dir(&target)?;}
                            else{defer(&mut directories,&p);return Ok(());}
                        }else{
                            let r:Reference=serde_json::from_str(r.as_deref().context("missing tracked reference")?)?;
                            let key=model::file_key(&target,&fs::symlink_metadata(&target)?);
                            let info=cloud::restic_placeholder(&target)?.ok_or_else(||self.conflict(&target,&key,format!("remote deletion conflicts with local data: {p}")))?;
                            if !info.clean||info.reference!=r{
                                return Err(self.conflict(&target,&key,format!("remote deletion conflicts with local edit: {p}")))
                            }
                            self.provider().remove(&target,&r)?;
                        }
                    }else if target.exists(){defer(&mut directories,&p);return Ok(());}
                    t.prepare_cached("DELETE FROM restic_files WHERE path=?1")?.execute([&p])?;
                    if emit_activities{
                        let item_kind=if kind=="dir"{cloudsync_base::sync_protocol::ItemKind::Dir}else{cloudsync_base::sync_protocol::ItemKind::File};
                        cloudsync_base::sync_protocol::emit_activity(&p,"removed",item_kind,removed_size,activity_now());
                    }
                    Ok(())
                })();
                if let Err(err)=step{page_err=Some(err);break;}
            }
            t.commit()?;
            if let Some(err)=page_err{return Err(err);}
        }
        let t=self.db.db.unchecked_transaction()?;
        t.execute("INSERT INTO meta VALUES('restic_head',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[serde_json::to_string(head)?])?;
        t.execute("DELETE FROM meta WHERE key=?1",[if adopt{"restic_publish_pending"}else{"restic_refresh_pending"}])?;
        t.commit()?;
        #[cfg(windows)]
        if self.provider.is_some() && !directories.is_empty() && self.w.verify().is_ok()
            && cloud::owned_root(&self.w.root).unwrap_or(false)
            && Rules::read(&self.w.state).is_ok_and(|current|serde_json::to_string(&current).ok()==serde_json::to_string(&rules).ok()){
            for (name,key) in directories.into_iter().rev(){
                if key.is_empty(){continue}
                if let Ok(path)=self.w.path(&name){
                    if let Some(provider)=&self.provider{let _=provider.directories.settle(&name,&path,&key);}
                }
            }
        }
        Ok(())
    }
    fn resume_published(&self)->Result<bool>{
        if let Some(snapshot)=restic::recover_publication(&self.w,&self.config,&self.label,&self.session)?{
            let head=Head{snapshot:snapshot.id,root:"workspace".into(),paths:snapshot.changed_paths};
            self.db.db.execute("INSERT INTO meta VALUES('restic_publish_pending',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[serde_json::to_string(&head)?])?;
        }
        let raw:Option<String>=self.db.db.query_row("SELECT value FROM meta WHERE key='restic_publish_pending'",[],|r|r.get(0)).optional()?;
        let Some(raw)=raw else{return Ok(false)};
        let head:Head=serde_json::from_str(&raw)?;
        self.refresh_session()?;
        self.stage(&head)?;
        self.apply(&head,true)?;
        restic::acknowledge_publication(&self.w,&head.snapshot)?;
        Ok(true)
    }
    pub fn attach(&self,selected:Option<&str>,source:&str)->Result<()>{
        // A first attach can be interrupted after staging and before its
        // first head. Treat durable receipts as recovery, too.
        if cloudsync_engine::pause_hydration::pause_active(&self.w.state.join("pause.request"))? &&
           (self.head()?.is_some()||pending_attach_receipt(&self.db.db)?||restic::publication_pending(&self.w)?) {
            ensure!(selected.is_none(),"workspace already attached or awaiting recovery");
            self.startup_attach_deferred.store(true,std::sync::atomic::Ordering::Relaxed);
            return Ok(())
        }
        self.resume_published()?;
        if let Some(raw)=self.db.db.query_row("SELECT value FROM meta WHERE key='restic_refresh_pending'",[],|r|r.get::<_,String>(0)).optional()?{
            let head:Head=serde_json::from_str(&raw)?;
            self.stage(&head)?;self.apply(&head,false)?;
            self.startup_attach_deferred.store(false,std::sync::atomic::Ordering::Relaxed);return Ok(())
        }
        if self.head()?.is_some(){ensure!(selected.is_none(),"workspace already attached");self.startup_attach_deferred.store(false,std::sync::atomic::Ordering::Relaxed);return Ok(())}
        let selected={
            let session=self.session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
            if let Some(s)=selected{Some(session.resolve(s)?)}else{session.latest(&self.label)?}
        };
        if let Some(snapshot)=selected{
            let head=Head{snapshot,root:source.trim_matches('/').into(),paths:None};
            self.stage_refresh(&head)?;self.apply(&head,false)?;
        }
        Ok(())
    }
    fn stage_refresh(&self,head:&Head)->Result<()>{
        self.stage(head)?;
        self.db.db.execute("INSERT INTO meta VALUES('restic_refresh_pending',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[serde_json::to_string(head)?])?;
        Ok(())
    }
    // Only observe existing local receipts/immutable remote snapshots here.
    // Session reopening and stage/protect/apply are deliberately outside this
    // retryable phase: both may issue remote writes, even during refresh.
    fn observe_refresh_head(&self)->Result<Option<ObservedRefresh>>{
        if let Some(raw)=self.db.db.query_row("SELECT value FROM meta WHERE key='restic_refresh_pending'",[],|r|r.get::<_,String>(0)).optional()?{
            return Ok(Some(ObservedRefresh::Pending(serde_json::from_str(&raw)?)))
        }
        let latest=self.session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.latest(&self.label)?;
        let Some(snapshot)=latest else{return Ok(None)};
        if self.head()?.is_some_and(|h|h.snapshot==snapshot){return Ok(None)}
        let previous=self.head()?;
        let paths=if let Some(previous)=previous.as_ref().filter(|head|head.root=="workspace"){
            self.session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.changed_paths(&previous.snapshot,&snapshot,"workspace")?
        }else{None};
        Ok(Some(ObservedRefresh::New(Head{snapshot,root:"workspace".into(),paths})))
    }
    fn apply_observed_refresh(&self,observed:Option<&ObservedRefresh>)->Result<()>{
        match observed{
            Some(ObservedRefresh::Pending(head))=>{self.stage(head)?;self.apply(head,false)?;}
            Some(ObservedRefresh::New(head))=>{self.stage_refresh(head)?;self.apply(head,false)?;}
            None=>{}
        }
        Ok(())
    }
    // Restore missing remote entries when a path is re-included. A local
    // file created or edited while excluded remains a local pending change.
    fn restore_reincluded(&self,rules:&Rules)->Result<()>{
        let mut after=String::new();
        loop{
            let rows=self.db.db.prepare_cached("SELECT x.path,f.kind,f.reference FROM restic_excluded x JOIN restic_files f ON f.path=x.path WHERE x.path>?1 ORDER BY x.path LIMIT 512")?
                .query_map([&after],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Option<String>>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            if rows.is_empty(){break}
            for (path,kind,raw) in rows{
                after=path.clone();if rules.excludes(&path){continue}
                let target=self.w.path(&path)?;
                match fs::symlink_metadata(&target){
                    Ok(m)=>{
                        ensure!(!m.file_type().is_symlink()&&(if kind=="dir"{m.is_dir()}else{m.is_file()}),"re-included path type conflict: {path}");
                        self.provider().policy(&target,false,false)?;
                    }
                    Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                        if kind=="dir"{fs::create_dir_all(&target)?;}
                        else{
                            if let Some(parent)=target.parent(){fs::create_dir_all(parent)?;}
                            let r:Reference=serde_json::from_str(raw.as_deref().context("missing excluded reference")?)?;
                            self.provider().create(&target,&r,0)?;
                        }
                    }
                    Err(e)=>return Err(e.into()),
                }
                self.db.db.execute("DELETE FROM restic_excluded WHERE path=?1",[path])?;
            }
        }
        Ok(())
    }
    fn policy(&self,mode:Scan)->Result<()>{
        let rules=Rules::read(&self.w.state)?;
        let _shell_results=rules.publish_shell_scope(&self.w.state,None);
        self.policy_with_rules(mode,&rules)
    }
    fn policy_with_rules(&self,mode:Scan,rules:&Rules)->Result<()>{
        let apply=|p:&Path|->Result<()>{
            let relative=p.strip_prefix(&self.w.root)?.to_str().context("invalid workspace path")?.replace('\\',"/");
            if !model::valid_path(&relative){return Ok(())}
            self.provider().policy(p,rules.excludes(&relative),true)
        };
        let walk=|dir:&Path,depth:usize|->Result<()>{
            for d in walkdir::WalkDir::new(dir).min_depth(depth).into_iter().filter_entry(|d|!d.file_name().to_string_lossy().eq_ignore_ascii_case(model::WORK)){
                let d=d?;apply(d.path())?;
            }Ok(())
        };
        match mode{
            Scan::Unchanged=>{},
            Scan::Full(_)=>walk(&self.w.root,1)?,
            Scan::Paths(paths)=>for(p,structural)in paths{
                let target=self.w.path(&p)?;
                if target.is_dir()&&structural{walk(&target,0)?;}
                else if target.exists(){apply(&target)?;}
            }
        }
        Ok(())
    }
    // Reconcile only from one current authorized rule snapshot; a failure
    // or changed rule leaves the persisted marker pending across restarts.
    fn reconcile_deferred_availability(&self)->Result<String>{
        let rules=Rules::read(&self.w.state)?;
        let _shell_results=rules.publish_shell_scope(&self.w.state,None);
        let checked=serde_json::to_string(&rules)?;
        self.w.verify()?;
        self.restore_reincluded(&rules)?;
        cloudsync_engine::backup_changes::observe(&self.w,&self.db,Scan::Full(true),false)?;
        self.policy_with_rules(Scan::Full(true),&rules)?;
        let current=serde_json::to_string(&Rules::read(&self.w.state)?)?;
        ensure!(checked==current,"availability rules changed during reconciliation");
        acknowledge_restic_availability(&self.db.db)?;
        Ok(checked)
    }
    #[cfg(windows)]
    fn reconcile_unchanged_directory_feedback(&self,rules:&Rules,changed_paths:Option<&[String]>){
        if self.provider.is_none() || self.w.verify().is_err()
            || !cloud::owned_root(&self.w.root).unwrap_or(false)
            || !Rules::read(&self.w.state).is_ok_and(|current|serde_json::to_string(&current).ok()==serde_json::to_string(rules).ok()){
            return;
        }
        let mut dirs=std::collections::BTreeSet::<String>::new();
        if let Some(paths)=changed_paths{
            for path in paths{
                if model::valid_path(path){
                    dirs.insert(path.clone());
                    for (end,_) in path.match_indices('/') {
                        dirs.insert(path[..end].to_owned());
                    }
                }
            }
        }else if let Ok(mut q)=self.db.db.prepare_cached("SELECT path FROM restic_files WHERE kind='dir'"){
            if let Ok(rows)=q.query_map([],|r|r.get::<_,String>(0)){
                for name in rows.flatten(){dirs.insert(name);}
            }
        }
        for name in dirs.into_iter().rev(){
            if !model::valid_path(&name) || rules.excludes(&name){continue}
            let tracked_dir:bool=self.db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM restic_files WHERE path=?1 AND kind='dir')")
                .and_then(|mut q|q.query_row([&name],|r|r.get(0))).unwrap_or(false);
            if !tracked_dir{continue}
            if let Ok(path)=self.w.path(&name){
                if let Ok(m)=fs::symlink_metadata(&path){
                    if m.is_dir()&&!m.file_type().is_symlink(){
                        let key=model::file_key(&path,&m);
                        if let Some(provider)=self.provider.as_ref().filter(|_|!key.is_empty()){let _=provider.directories.settle(&name,&path,&key);}
                    }
                }
            }
        }
    }
    pub fn commit(&self)->Result<()>{self.commit_changes(None)}
    fn commit_changes(&self,paths:Option<std::collections::BTreeMap<String,bool>>)->Result<()>{
        cloudsync_base::sync_protocol::emit_sync_start();
        self.w.verify()?;
        self.resume_published()?;
        let pending:bool=refresh_pending(&self.db.db)?;
        ensure!(!pending,"resolve the pending remote change before publishing a snapshot");
        self.provider().status(1);
        let rules=Rules::read(&self.w.state)?;
        let _shell_results=rules.publish_shell_scope(&self.w.state,None);
        self.restore_reincluded(&rules)?;
        let head=self.head()?;
        #[cfg(windows)]
        let changed_paths_for_feedback:Option<Vec<String>>=paths.as_ref().map(|m|m.keys().cloned().collect());
        let result=if let (Some(paths),Some(head))=(paths,head.as_ref().filter(|head|head.root=="workspace")){
            restic::backup_changed(&self.w,&self.config,&self.label,self.session.clone(),&head.snapshot,&paths)?
        }else{restic::backup_with_session(&self.w,&self.config,&self.password,&self.label,Some(self.session.clone()),head.as_ref().map(|h|(h.snapshot.as_str(),h.root.as_str())))?};
        if let Some(s)=result{
            let head=Head{snapshot:s.id.clone(),root:"workspace".into(),paths:s.changed_paths.clone()};
            self.db.db.execute("INSERT INTO meta VALUES('restic_publish_pending',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[serde_json::to_string(&head)?])?;
            self.resume_published()?;
            println!("SNAPSHOT {}",serde_json::to_string(&s)?);
        }else{
            #[cfg(windows)]
            self.reconcile_unchanged_directory_feedback(&rules,changed_paths_for_feedback.as_deref());
        }
        let (files,bytes):(u64,u64)=self.db.db.query_row("SELECT files,bytes FROM restic_statistics WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        cloudsync_base::sync_protocol::emit_sync_summary(files,bytes,None);self.provider().status(0);Ok(())
    }
    pub fn detach(&mut self)->Result<()>{
        let reject=cloudsync_engine::pause_hydration::Controller::initial(self.pause_hydration,&self.w.state)?;
        self.detach_with_pause_hydration(reject)
    }
    fn detach_with_pause_hydration(&mut self,reject:bool)->Result<()>{
        ensure!(!self.startup_attach_deferred.load(std::sync::atomic::Ordering::Relaxed),
            "Repository startup recovery is pending; resume syncing before detaching");
        if cloudsync_engine::pause_hydration::pause_active(&self.w.state.join("pause.request"))? {
            ensure!(!pending_attach_receipt(&self.db.db)?&&!restic::publication_pending(&self.w)?,
                "Pending repository recovery is paused; resume syncing before detaching");
        }
        // Standalone detach opens the provider without attach(). Never discard
        // a partially applied remote tree while promising a complete local copy.
        self.w.verify()?;
        ensure!(!refresh_pending(&self.db.db)?,
            "Repository refresh is incomplete; resume syncing before detaching");
        ensure!(self.pending_cloud_transition.is_none(),"Restic attach transition has not completed");
        let transition=match self.registered_family.as_ref(){
            Some(v)=>v.begin_configured_detach(&self.w,&self.config)?,
            None=>None, // genuine isolated repository fixture
        };
        cloudsync_base::sync_protocol::emit_detach_start();
        self.provider().set_pause_hydration_reject(reject)?;
        self.resume_published()?;
        #[cfg(test)] eprintln!("Hydrate repository placeholders");
        let hydrated=cloud::hydrate_tree(&self.w.root);
        if reject{hydrated.context("Could not download files while pause hydration is rejected; resume syncing before detaching")?;}else{hydrated?;}
        self.w.verify()?;
        #[cfg(test)] eprintln!("Disconnect repository callbacks");
        self.provider.as_mut().context("repository provider disconnected")?.disconnect()?;
        drop(self.provider.take());
        #[cfg(test)] eprintln!("Revert hydrated placeholders");
        cloud::revert_tree(&self.w.root,false)?;
        cloud::ensure_plain_tree(&self.w.root)?;
        self.w.verify()?;
        #[cfg(test)] eprintln!("Unregister repository root");
        cloud::unregister(&self.w.root)?;
        if let Some(pending)=transition{
            let verified=self.registered_family.as_ref().context("Restic detach owner unavailable")?;
            pending.commit(&self.w,verified,&self.config)?;
        }
        self.store.delete_file(&format!("cloudsync/refs/{}.json",self.db.epoch()?))?;
        let t=self.db.db.unchecked_transaction()?;
        t.execute_batch("DELETE FROM restic_pins;DELETE FROM restic_files;DELETE FROM restic_stage;DELETE FROM restic_excluded;DELETE FROM restic_remove;DELETE FROM backup_ids;DELETE FROM backup_dirty;UPDATE meta SET value='1' WHERE key='backup_full';" )?;
        clear_detached_metadata(&t)?;
        t.commit()?;
        cloudsync_base::sync_protocol::emit_detach_ok();Ok(())
    }
    pub fn run(&mut self,policy:Policy,remote_check:Duration)->Result<()>{
        use cloudsync_base::transfer::{Capabilities,Method};
        Capabilities{files:false,upload:Method::Archive,download:Method::Archive}.publish();
        let (tx,mut rx)=cloudsync_base::observer::wake_channel();
        let signal=tx.clone();
        let mut observer=match Observer::start(&self.w.root,move||{let _=signal.try_send(());}){
            Ok(o)=>Some(o),
            Err(error)=>{eprintln!("Restic mounted local filesystem watcher unavailable ({error:#}); falling back to periodic metadata scans");None}
        };
        let fallback_poll=policy.quiet.min(Duration::from_secs(30)).max(Duration::from_secs(5));
        let mut last_observer_retry=Instant::now();
        let mut last_fallback_scan=Instant::now();
        let mut fallback_dirty=false;
        let mut pending=Pending::new(policy)?;
        let mut last_verify=Instant::now();let mut last_remote=Instant::now();let mut last_compact=Instant::now();let mut last_pins=Instant::now();
        let mut pending_audit=cloud::PendingAuditScheduler::new();
        let mut audit_startup_done=false;
        let mut auto_repair=cloudsync_base::sync_autorepair::AutoRepair::new("restic",self.w.state.clone());
        let mut rules=serde_json::to_string(&Rules::read(&self.w.state)?)?;
        pending.changed(Instant::now());
        if let Some(o)=&observer{let _=o.take(false);}
        let mut hydration=cloudsync_engine::pause_hydration::Controller::new(self.pause_hydration);
        let observation=hydration.refresh(&self.w.state,true,|reject|self.provider().set_pause_hydration_reject(reject))?;
        let mut paused=false;
        if observation.reject_new_fetch { mark_restic_availability_deferred(&self.db.db)?; }
        if observation.paused!=paused{cloudsync_base::sync_protocol::emit_sync_paused(observation.paused);paused=observation.paused;}
        if !self.startup_attach_deferred.load(std::sync::atomic::Ordering::Relaxed){
            let scan=cloudsync_engine::backup_changes::observe(&self.w,&self.db,Scan::Full(true),true)?;
            if !observation.reject_new_fetch&&!restic_availability_deferred(&self.db.db)?{self.policy(scan)?;}
        }
        let controls=cloudsync_base::sync_runtime::ControlFiles::new(&self.w.state);
        loop{
            if controls.take_stop()?{return Ok(())}
            let observation=hydration.refresh(&self.w.state,true,|reject|self.provider().set_pause_hydration_reject(reject))?;
            if observation.reject_new_fetch&&!restic_availability_deferred(&self.db.db)?{
                mark_restic_availability_deferred(&self.db.db)?;
            }
            if observation.paused!=paused{cloudsync_base::sync_protocol::emit_sync_paused(observation.paused);paused=observation.paused;}
            if self.startup_attach_deferred.load(std::sync::atomic::Ordering::Relaxed){
                // Reject a queued detach before retrying recovery. Otherwise a
                // failed attach can leave the UI waiting and later detach unexpectedly.
                if controls.take_detach()? {
                    cloudsync_base::sync_protocol::emit_detach_error("Repository startup recovery is pending; resume syncing and retry after recovery");
                }
                if observation.paused{
                    rx.wait(Duration::from_secs(1));continue;
                }
                if let Err(error)=self.attach(None,"workspace"){
                    cloudsync_base::sync_protocol::emit_sync_error(&format!("repository startup recovery deferred: {error:#}"));
                    rx.wait(Duration::from_secs(1));continue;
                }
                if self.startup_attach_deferred.load(std::sync::atomic::Ordering::Relaxed){rx.wait(Duration::from_secs(1));continue;}
                mark_restic_availability_deferred(&self.db.db)?;
                pending.changed(Instant::now());
            }
            let detach_requested=controls.take_detach()?;
            if detach_requested && refresh_pending(&self.db.db)? {
                // Keep the provider running so the refresh below can recover.
                cloudsync_base::sync_protocol::emit_detach_error("Repository refresh is incomplete; resume syncing and retry after recovery");
            }else if detach_requested{
                match self.detach_with_pause_hydration(observation.reject_new_fetch){
                    Ok(())=>return Ok(()),
                    Err(error)=>{if !observation.reject_new_fetch||self.provider.is_none(){return Err(error)}cloudsync_base::sync_protocol::emit_detach_error(&format!("{error:#}"));}
                }
            }
            #[cfg(windows)]
            if !observation.paused{self.provider().maintain_search_index();}
            let now=Instant::now();
            if observer.is_none()&&last_observer_retry.elapsed()>=Duration::from_secs(30){
                last_observer_retry=now;
                let signal=tx.clone();
                match Observer::start(&self.w.root,move||{let _=signal.try_send(());}){
                    Ok(o)=>{let _=o.take(false);observer=Some(o);fallback_dirty=false;eprintln!("Restic mounted local filesystem watcher recovered");}
                    Err(error)=>{eprintln!("Restic mounted local filesystem watcher retry failed ({error:#}); continuing periodic metadata scans");}
                }
            }
            if !observation.reject_new_fetch&&restic_availability_deferred(&self.db.db)?{
                match self.reconcile_deferred_availability(){
                    Ok(checked)=>{rules=checked;last_verify=now;last_pins=now;pending.changed(now);}
                    Err(error)=>{eprintln!("Availability reconciliation deferred: {error:#}");rx.wait(Duration::from_secs(1));continue;}
                }
            }
            if !observation.reject_new_fetch&&last_compact.elapsed()>=Duration::from_secs(3600){
                if let Err(e)=self.compact_protection(){eprintln!("Reference maintenance deferred: {e:#}");}
                last_compact=now;
            }
            // Cloud Filter only records the Explorer pinned/unpinned intent; it
            // does not ask the provider to hydrate or dehydrate. Re-apply pin
            // policy cheaply every two seconds (including while synchronized
            // writes are paused) when new hydration is allowed, so pin intents
            // take effect instead of waiting for the 15-minute verify
            // scan. Unpinned files are validated against the repository before
            // release, so an unavailable snapshot never loses the local copy.
            if !observation.reject_new_fetch&&last_pins.elapsed()>=Duration::from_secs(2){
                last_pins=now;
                if let Err(e)=self.policy(Scan::Full(false)){cloudsync_base::sync_protocol::emit_sync_error(&format!("repository availability reconciliation: {e:#}"));}
            }
            let fallback_due=observer.is_none()&&last_fallback_scan.elapsed()>=fallback_poll;
            let requested=if let Some(o)=&observer{o.take(false)}
                else if fallback_due{last_fallback_scan=now;Scan::Full(false)}
                else{Scan::Unchanged};
            let mode=match cloudsync_engine::backup_changes::observe(&self.w,&self.db,requested,true){
                Ok(mode)=>mode,
                Err(error)=>{if let Some(observer)=&observer{observer.invalidate();}cloudsync_base::sync_protocol::emit_sync_error(&format!("{error:#}"));rx.wait(Duration::from_secs(1));continue}
            };
            if !matches!(mode,Scan::Unchanged){
                if fallback_due{
                    if !fallback_dirty{pending.changed(now);fallback_dirty=true;}
                }else{
                    pending.changed(now);
                }
                if !observation.reject_new_fetch{if let Err(e)=self.policy(mode){cloudsync_base::sync_protocol::emit_sync_error(&format!("{e:#}"));}}
            }
            if controls.take_sync(observation.paused)?{
                let scan=cloudsync_engine::backup_changes::observe(&self.w,&self.db,Scan::Full(true),false)?;if !observation.reject_new_fetch{self.policy(scan)?;}
                pending.changed(now);
            }
            let new_rules=serde_json::to_string(&Rules::read(&self.w.state)?)?;
            if !observation.reject_new_fetch&&new_rules!=rules{
                self.restore_reincluded(&Rules::read(&self.w.state)?)?;
                let scan=cloudsync_engine::backup_changes::observe(&self.w,&self.db,Scan::Full(true),false)?;
                self.policy(scan)?;rules=new_rules;pending.changed(now);
            }
            if !observation.reject_new_fetch&&last_verify.elapsed()>=Duration::from_secs(900){
                let scan=cloudsync_engine::backup_changes::observe(&self.w,&self.db,Scan::Full(true),false)?;
                self.policy(scan)?;pending.changed(now);last_verify=now;
            }
            let late_observation=hydration.refresh(&self.w.state,true,|reject|self.provider().set_pause_hydration_reject(reject))?;
            if late_observation.reject_new_fetch&&!restic_availability_deferred(&self.db.db)?{
                mark_restic_availability_deferred(&self.db.db)?;
            }
            if late_observation.paused!=paused{cloudsync_base::sync_protocol::emit_sync_paused(late_observation.paused);paused=late_observation.paused;}
            if !late_observation.paused&&!restic_availability_deferred(&self.db.db)?{
                let refresh_with_retry=|this:&mut Self,auto_repair:&mut cloudsync_base::sync_autorepair::AutoRepair|->Result<()>{
                    use cloudsync_base::sync_autorepair::RetryOperationClass;
                    // Snapshot recovery can send a durable candidate; reopening
                    // a repository also creates/removes lock objects. Neither is
                    // a read-only observation and neither may be replayed by the
                    // fast loop. Their normal recovery guards remain authoritative.
                    auto_repair.run_qualified_operation(RetryOperationClass::DurableMutationOrRecovery,
                        ||{this.resume_published()?;this.refresh_session()},
                        ||controls.stop_pending().unwrap_or(true),cloudsync_transfer_io::sleep)?;
                    let observed=auto_repair.run_qualified_operation(RetryOperationClass::ReadOnlyObservation,
                        ||this.observe_refresh_head(),
                        ||controls.stop_pending().unwrap_or(true),cloudsync_transfer_io::sleep)?;
                    // stage() also publishes the snapshot protection reference.
                    // Even a transient-looking error must retain its normal
                    // pending/recovery behavior rather than re-entering stage.
                    auto_repair.run_qualified_operation(RetryOperationClass::DurableMutationOrRecovery,
                        ||this.apply_observed_refresh(observed.as_ref()),
                        ||controls.stop_pending().unwrap_or(true),cloudsync_transfer_io::sleep)?;
                    auto_repair.record_ok();
                    Ok(())
                };
                let emit_restic_error=|e:&anyhow::Error|{
                    if cloudsync_base::sync_autorepair::is_offline_sync_error(e){
                        cloudsync_base::sync_protocol::emit_sync_status_error("offline",None,&format!("{e:#}"));
                    }else{
                        cloudsync_base::sync_protocol::emit_sync_error(&format!("{e:#}"));
                    }
                };
                let refresh_pending:bool=refresh_pending(&self.db.db)?;
                if refresh_pending||!remote_check.is_zero()&&last_remote.elapsed()>=remote_check{
                    match refresh_with_retry(self,&mut auto_repair){Ok(())=>{},Err(e)=>{self.provider().status(2);emit_restic_error(&e);last_remote=now;rx.wait(Duration::from_secs(1));continue}}
                    last_remote=now;
                }
                if pending.due(now){
                    if !remote_check.is_zero(){if let Err(e)=refresh_with_retry(self,&mut auto_repair){self.provider().status(2);emit_restic_error(&e);rx.wait(Duration::from_secs(1));continue}}
                    pending.attempted(now);
                    match self.commit_changes(cloudsync_engine::backup_changes::pending(&self.db)?){
                        Ok(())=>{
                            auto_repair.record_ok();
                            cloudsync_engine::backup_changes::complete(&self.db)?;
                            pending.completed();
                            fallback_dirty=false;
                            cloudsync_base::sync_protocol::emit_sync_ok();
                            #[cfg(windows)]
                            if !audit_startup_done{
                                audit_startup_done=true;
                                if let Ok(parsed_rules)=Rules::read(&self.w.state){
                                    let _=self.audit_pending_restic_root(&parsed_rules,&mut pending_audit,true);
                                }
                            }
                        }
                        Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref())=>{
                            cloudsync_base::upload_source::emit_sync_deferred();
                        }
                        Err(e)=>{self.provider().status(2);emit_restic_error(&e);}
                    }
                }
            }
            #[cfg(windows)]
            if !paused&&!restic_availability_deferred(&self.db.db)?&&pending_audit.should_run(Instant::now()){
                if let Ok(parsed_rules)=Rules::read(&self.w.state){
                    if self.audit_pending_restic_root(&parsed_rules,&mut pending_audit,false).needs_resync{
                        pending.changed(Instant::now());
                    }
                }
            }
            rx.wait(Duration::from_secs(1));
        }
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    #[ignore = "requires disposable Windows Cloud Filter integration"]
    fn restic_workspace_hydration_and_backup(){
        assert_eq!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref(),Ok("1"));
        cloud::expose_placeholders().unwrap();
        let mut t=cloud::sync_root_tempdir("restic-cf-").unwrap();
        let source=t.path().join("source");let root=t.path().join("workspace");fs::create_dir(&source).unwrap();fs::create_dir(&root).unwrap();
        let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),t.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="test-repository-password";
        restic::init(&cfg,password).unwrap();
        fs::create_dir(source.join("settled")).unwrap();
        let bytes=vec![0xA3;2*1024*1024];fs::write(source.join("file.bin"),&bytes).unwrap();
        let snap=restic::backup(&source,&t.path().join("source-state"),&cfg,password,"mount-test").unwrap().unwrap();
        // Do not let TempDir delete the registered tree when attach or detach
        // fails. Re-enable cleanup only after verifying strict absence.
        t.disable_cleanup(true);
        let mounted=Mounted::open(&root,&t.path().join("state"),&cfg,password,"mount-test").unwrap();
        mounted.attach(Some(&snap.id),"workspace").unwrap();
        assert!(cloud::owned_root(&root).unwrap());
        let explorer=cloud::explorer_registered(&root).unwrap();
        eprintln!("Restic mounted: Cloud Filter owned, Explorer registered={explorer}");
        if std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref()==Ok("1"){assert!(explorer);}
        assert!(cloud::is_placeholder(&root.join("settled")));
        let p=root.join("file.bin");
        assert!(cloud::restic_placeholder(&p).unwrap().is_some());
        assert_eq!(cloud::placeholder_on_disk_bytes(&p).unwrap(),Some(0));
        let wait_on_disk=|target:&Path,min_bytes:u64|{
            // Buffered reads can return from the system cache before hydrated clusters
            // commit to NTFS OnDiskDataSize; wait boundedly without pinning the file.
            let deadline=Instant::now()+Duration::from_secs(15);
            loop{
                let on_disk=cloud::placeholder_on_disk_bytes(target).unwrap().unwrap();
                if on_disk>=min_bytes{break;}
                assert!(Instant::now()<deadline,"hydrated Restic placeholder has not reached disk: {on_disk}");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        assert_eq!(fs::read(&p).unwrap(),bytes);
        wait_on_disk(&p,bytes.len() as u64);
        eprintln!("Restic read verified {} hydrated bytes",bytes.len());
        assert!(std::process::Command::new("attrib.exe").args(["-P","+U"]).arg(&p).status().unwrap().success());
        mounted.policy(Scan::Full(false)).unwrap();
        assert_eq!(cloud::placeholder_on_disk_bytes(&p).unwrap(),Some(0));
        std::fs::write(root.join("new.txt"),b"new local content").unwrap();
        mounted.commit().unwrap();
        let head=mounted.head().unwrap().unwrap();
        assert_ne!(head.snapshot,snap.id);
        assert_eq!(cloud::placeholder_on_disk_bytes(&p).unwrap(),Some(0));
        eprintln!("Verify published repository data");
        {
            let session=Session::open(&cfg,password,None).unwrap();
            assert_eq!(session.read_range(&head.snapshot,"workspace/file.bin",0,16).unwrap(),vec![0xA3;16]);
            assert_eq!(session.read_range(&head.snapshot,"workspace/new.txt",0,17).unwrap(),b"new local content");
        }
        // Simulate interruption after recording the refresh, before apply.
        let mut mounted=mounted;
        mounted.stage_refresh(&Head{paths:None,..head}).unwrap();
        assert!(mounted.detach().unwrap_err().to_string().contains("refresh is incomplete"));
        assert!(refresh_pending(&mounted.db.db).unwrap());
        assert!(cloud::owned_root(&root).unwrap());
        assert_eq!(cloud::placeholder_on_disk_bytes(&p).unwrap(),Some(0));
        mounted.attach(None,"workspace").unwrap();
        assert!(!refresh_pending(&mounted.db.db).unwrap());
        eprintln!("Hydrate before detach");
        assert_eq!(fs::read(&p).unwrap(),bytes);
        wait_on_disk(&p,bytes.len() as u64);
        eprintln!("Detach repository workspace");
        mounted.detach().unwrap();
        assert!(mounted.head().unwrap().is_none());
        assert!(root.join("settled").is_dir()&&!cloud::is_placeholder(&root.join("settled")));
        let binding:Option<String>=mounted.db.db.query_row("SELECT value FROM meta WHERE key='restic_binding'",[],|r|r.get(0)).optional().unwrap();
        assert!(binding.is_none());
        assert_eq!(fs::read(&p).unwrap(),bytes);
        assert_eq!(fs::read(root.join("new.txt")).unwrap(),b"new local content");
        assert!(!cloud::owned_root(&root).unwrap());
        assert!(!cloud::explorer_registered(&root).unwrap());
        eprintln!("Drop detached workspace");
        drop(mounted);
        cloud::ensure_retirement_unregistered_root(&root).unwrap();
        cloud::ensure_plain_tree(&root).unwrap();
        t.disable_cleanup(false);
        println!("RESTIC_CF_COMPLETE restic_workspace::tests::restic_workspace_hydration_and_backup");
    }
}
