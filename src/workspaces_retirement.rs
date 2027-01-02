//! The workspace registry with its retirement. Taking a WPS workspace out asks the
//! journals of the WPS engine first, so this part stays above cloudsync-engine.
pub use cloudsync_engine::workspaces::*;
#[cfg(windows)]
use {anyhow::{ensure,Context,Result},std::{fs::File,path::Path}};
#[cfg(test)]
use std::fs;
#[cfg(all(test,windows))]
use std::path::PathBuf;

#[cfg(test)]
fn legacy_registry(directory:std::path::PathBuf)->Registry{
    allow_legacy_projection_in_this_test();
    Registry{directory,user_scope:None}
}

/// Retirement and removal of registered workspaces.
#[cfg(windows)]
pub trait RegistryRetirement{
    fn retire_preserve(&self,profile:&str,root:&Path,state:&Path)->Result<()>;
    fn retire_for_wps_local_recovery(&self,profile:&str,root:&Path,state:&Path)->Result<()>;
    fn run_retired_wps_local_recovery(&self,profile:&str,root:&Path,state:&Path,
        recovery_target:&RecoveryTarget,action:impl FnOnce(&Registration,&RecoveryTarget)->Result<serde_json::Value>)->Result<serde_json::Value>;
    fn finish_retired_wps_keep_local(&self,profile:&str,root:&Path,state:&Path,
        action:impl FnOnce(&Registration)->Result<()>)->Result<()>;
    fn prepare_uninstall(&self)->Result<()>;
    #[doc(hidden)]
    fn existing_workspace_locks(record:&Registration)->Result<Vec<File>>;
    #[doc(hidden)]
    fn qualify_preserved_tree(record:&Registration)->Result<Vec<File>>;
}
#[cfg(windows)]
impl RegistryRetirement for Registry{
    fn retire_preserve(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        self.retire_with(profile,root,state,|record|{
            // Conservative compatibility guard for older same-install agents.
            // Current primary agent admission is also fenced by the lease.
            crate::cloud::check_workspace_retire_idle()?;
            let held=Self::qualify_preserved_tree(record)?;
            crate::cloud::check_workspace_retire_idle()?;
            Ok(held)
        })
    }
    fn retire_for_wps_local_recovery(&self,profile:&str,root:&Path,state:&Path)->Result<()>{
        self.retire_with_policy(profile,root,state,true,|record|{
            ensure!(record.mode=="wps","local recovery currently supports WPS only");
            crate::cloud::check_workspace_retire_idle()?;
            let held=Self::existing_workspace_locks(record)?;
            crate::cloud::expose_placeholders()?;
            // Only root registration is checked. Special/untracked items in
            // an ordinary workspace are individually retained, not traversed.
            if record.cloud{
                ensure!(crate::cloud::owned_root(&record.root)?,"original Files-On-Demand root ownership is unavailable");
            }else{crate::cloud::ensure_retirement_unregistered_root(&record.root)?;}
            Ok(held)
        })
    }
    fn run_retired_wps_local_recovery(&self,profile:&str,root:&Path,state:&Path,
        recovery_target:&RecoveryTarget,action:impl FnOnce(&Registration,&RecoveryTarget)->Result<serde_json::Value>)->Result<serde_json::Value>{
        let _primary=self.profile_lock(profile,false,true)?;
        let _auxiliary=self.profile_lock(profile,true,true)?;
        let _registry=self.retirement_registry_lock()?;
        let records=self.list_unlocked()?;
        let record=records.find(profile)?.context("retired workspace registration unavailable")?;
        ensure!(record.retired&&record.mode=="wps"&&record.cloud==record.cleanup_pending,"workspace is not retired WPS");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"retired workspace or index changed");
        let _workspace=Self::existing_workspace_locks(record)?;
        crate::cloud::check_workspace_retire_idle()?;
        if record.cloud{
            ensure!(crate::cloud::owned_root(&record.root)?,"retired Files-On-Demand root ownership unavailable");
        }else{crate::cloud::ensure_retirement_unregistered_root(&record.root)?;}
        let parent=recovery_target.path().parent().context("recovery parent unavailable")?.canonicalize()?;
        let leaf=recovery_target.path().file_name().context("recovery leaf unavailable")?.to_str().context("invalid recovery name")?;
        let suffix=leaf.strip_prefix("CloudSync-Recovery-").context("invalid recovery name")?;
        ensure!(suffix.len()==32&&suffix.bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f')),"invalid recovery name");
        let target=parent.join(leaf);
        ensure!(recovery_target.path()==target,"recovery parent changed");
        crate::managed_local_security::ordinary(&parent,true)?;
        crate::managed_local_security::local_ntfs(&parent)?;
        let root_id=identity(&record.root)?;let parent_id=identity(&parent)?;
        ensure!(parent_id==recovery_target.parent_id()&&root_id.split_once(':').is_some_and(|(v,_)|!v.is_empty()&&parent_id.split_once(':').is_some_and(|(p,_)|p==v)),"recovery parent physical identity or volume changed");
        records.require_known_folders()?;
        check_unclaimed(&records.claims(),None,&target).context("choose recovery folder outside every workspace and index")?;
        ensure!(!target.try_exists()?,"recovery scope collision");
        match action(record,recovery_target){
            Ok(report)=>Ok(report),
            Err(_)=>Ok(serde_json::json!({"schema":1,"profile":profile,"status":if record.cleanup_pending{"retired_pending"}else{"retired_cleanup_unverified"},
                "moved_to_recovery":null,"retained":null,"unknown":null,"recovery_directory":null,"proposed_recovery_directory":target,
                "remote_mutations":false,"disk_space_freed":false,"remaining_cloud_registration":record.cloud})),
        }
    }
    fn finish_retired_wps_keep_local(&self,profile:&str,root:&Path,state:&Path,
        action:impl FnOnce(&Registration)->Result<()>)->Result<()>{
        let _primary=self.profile_lock(profile,false,true)?;
        let _auxiliary=self.profile_lock(profile,true,true)?;
        let _registry=self.retirement_registry_lock()?;
        let mut record=self.list_unlocked()?.take(profile)?.context("pending retired workspace unavailable")?;
        ensure!(record.retired&&record.cleanup_pending&&record.cloud&&record.mode=="wps","workspace is not retired pending WPS");
        ensure!(root.canonicalize()?==record.root&&state.canonicalize()?==record.state
            &&identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"retired workspace/index changed");
        let _workspace=Self::existing_workspace_locks(&record)?;
        crate::cloud::check_workspace_retire_idle()?;
        action(&record)?;
        crate::cloud::ensure_retirement_unregistered_root(&record.root)?;
        crate::cloud::ensure_plain_tree(&record.root)?;
        ensure!(identity(&record.root)?==record.root_id&&identity(&record.state)?==record.state_id,"retired workspace/index changed");
        record.cloud=false;record.cleanup_pending=false;self.save(&record)
    }
    fn prepare_uninstall(&self)->Result<()>{
        let _lock=self.retirement_registry_lock()?;
        let mut records=self.list_unlocked()?.all_usable()?;
        let mut leases=Vec::new();
        let mut plain_only=std::collections::HashSet::new();
        let mut unstarted=std::collections::HashSet::new();
        // Preflight all profiles before changing the first one. Retained
        // locks also cover independent CLI writers without a desktop profile.
        for r in &records{
            ensure!(!r.cleanup_pending,"workspace recovery pending for profile {}",r.profile);
            if !r.cloud{continue}
            ensure!(!r.retired,"retired cloud workspace requires recovery");
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,
                "workspace or index unavailable: {}",r.profile);
            leases.push(self.profile_lock_under_registry(&r.profile,false,true)?);
            leases.push(self.profile_lock_under_registry(&r.profile,true,true)?);
            let pair=Self::lock_detach_pair(&r.root,&r.state)?;
            if pair.unstarted{
                ensure!(r.mode!="direct","Direct workspace has lost its instance locks");
                unstarted.insert(r.profile.clone());
                plain_only.insert(r.profile.clone());
            }
            leases.extend(pair.held);
            if r.mode=="wps"{crate::wps::sync::check_removal_journals(&r.state)?;}
            if crate::cloud::owned_root(&r.root)?{
                ensure!(r.mode!="restic"&&!plain_only.contains(&r.profile),
                    "keep files locally and disconnect profile {} before uninstalling",r.profile);
                crate::cloud::check_local_revert_tree(&r.root)?;
            }else{
                crate::cloud::ensure_retirement_unregistered_root(&r.root)?;
                crate::cloud::ensure_plain_tree(&r.root)?;
                plain_only.insert(r.profile.clone());
            }
        }
        // No instance lock exists for these records. An independent CLI can
        // create one while other profiles are being checked.
        for r in records.iter().filter(|r|unstarted.contains(&r.profile)){
            crate::model::hold_unstarted_layout(&r.root,&r.state)?;
        }
        for r in records.iter_mut().filter(|r|r.cloud){
            ensure!(identity(&r.root)?==r.root_id&&identity(&r.state)?==r.state_id,
                "workspace or index changed during uninstall");
            if r.mode=="restic"||plain_only.contains(&r.profile){
                crate::cloud::ensure_retirement_unregistered_root(&r.root)?;
                crate::cloud::ensure_plain_tree(&r.root)?;
            }else{
                crate::cloud::detach(&r.root,None,None)?;
            }
            if unstarted.contains(&r.profile){
                crate::model::hold_unstarted_layout(&r.root,&r.state)?;
            }
            r.cloud=false;self.save(r)?;
        }
        Ok(())
    }
    fn existing_workspace_locks(record:&Registration)->Result<Vec<File>>{
        let retained=Self::lock_existing_pair(&record.root,&record.state)?;
        if record.mode=="wps"{crate::wps::sync::check_removal_journals(&record.state)?;}
        Ok(retained)
    }
    fn qualify_preserved_tree(record:&Registration)->Result<Vec<File>>{
        crate::cloud::expose_placeholders()?;
        let locks=Self::lock_detach_pair(&record.root,&record.state)?;
        if locks.unstarted{
            // Direct publishes its registration only after successful open.
            ensure!(matches!(record.mode.as_str(),"native"|"wps"|"restic"|"google-drive"|"onedrive"),
                "registered workspace has lost its instance locks");
        }else{
            crate::cloud::ensure_retirement_unregistered_root(&record.root)?;
            crate::cloud::ensure_plain_tree(&record.root)?;
        }
        if record.mode=="wps"{crate::wps::sync::check_removal_journals(&record.state)?;}
        Ok(locks.held)
    }
}

#[cfg(all(test,windows))]
mod retirement_tests{
    use super::*;
    use std::fs::{self,OpenOptions};
    #[test]
    fn detached_workspace_preserves_binding_until_both_live_locks_release()->Result<()>{
        let t=tempfile::tempdir()?;
        let reg=legacy_registry(t.path().join("registry"));
        let root=t.path().join("root");
        let state=t.path().join("state");
        let work=root.join(crate::model::WORK);
        fs::create_dir_all(&work)?;
        reg.register("fixture",&root,&state,"wps",true)?;
        fs::write(root.join("local"),b"resident")?;
        fs::write(state.join("baseline"),b"index")?;
        let locks=[work.join("instance.lock"),state.join("instance.lock")];
        for path in &locks{File::create(path)?;}
        // Exercise the filesystem phase independently from the machine-wide census.
        let retire=||reg.retire_with("fixture",&root,&state,Registry::qualify_preserved_tree);
        assert!(retire().is_err());
        reg.detached("fixture")?;
        let path=reg.directory.join("fixture.json");
        let active=fs::read(&path)?;
        for lock in &locks{
            let held=OpenOptions::new().read(true).write(true).open(lock)?;
            fs2::FileExt::try_lock_exclusive(&held)?;
            let error=retire().unwrap_err();
            assert!(error.to_string().contains("workspace or index is active"),"{error:#}");
            assert_eq!(fs::read(&path)?,active);
            assert_eq!(reg.retirement_status("fixture")?,"active");
            drop(held);
        }
        retire()?;
        assert_eq!(reg.retirement_status("fixture")?,"retired");
        assert!(reg.select(&root.join("local")).is_err());
        assert!(reg.admit_desktop_profile("fixture").is_err());
        assert_eq!(fs::read(root.join("local"))?,b"resident");
        assert_eq!(fs::read(state.join("baseline"))?,b"index");
        Ok(())
    }
}
#[cfg(all(test,windows))]
mod retirement_existing_lock_tests{
    use super::*;
    #[test]
    fn uninstall_handles_unstarted_plain_workspace_without_creating_locks()->Result<()>{
        let temp=tempfile::tempdir()?;
        let reg=legacy_registry(temp.path().join("registry"));
        let root=temp.path().join("plain");
        let state=temp.path().join("state");
        fs::create_dir(&root)?;
        reg.register("fixture",&root,&state,"wps",true)?;
        fs::write(root.join("file"),b"kept")?;
        reg.prepare_uninstall()?;
        assert!(!reg.list()?[0].cloud);
        assert!(!root.join(crate::model::WORK).exists());
        assert!(!state.join("instance.lock").exists());
        assert_eq!(fs::read(root.join("file"))?,b"kept");
        Ok(())
    }
    #[test]
    fn uninstall_preflights_every_workspace_before_clearing_plain_registrations()->Result<()>{
        let temp=tempfile::tempdir()?;
        let reg=legacy_registry(temp.path().join("registry"));
        for name in ["first","second"]{
            let root=temp.path().join(name);
            let state=temp.path().join(format!("{name}-index"));
            fs::create_dir(&root)?;
            reg.register(name,&root,&state,"wps",true)?;
            fs::create_dir(root.join(crate::model::WORK))?;
            File::create(root.join(crate::model::WORK).join("instance.lock"))?;
            File::create(state.join("instance.lock"))?;
            fs::write(root.join("keep"),name)?;
        }
        let records=reg.list()?;
        let last=records.last().unwrap();
        let unchanged=||->Result<()>{
            assert!(reg.list()?.iter().all(|r|r.cloud));
            for r in &records{assert_eq!(fs::read_to_string(r.root.join("keep"))?,r.profile);}
            Ok(())
        };
        let active=reg.admit_desktop_profile(&last.profile)?;
        assert!(reg.prepare_uninstall().is_err());unchanged()?;drop(active);
        let helper=reg.admit_desktop_auxiliary(&last.profile)?;
        assert!(reg.prepare_uninstall().is_err());unchanged()?;drop(helper);
        let db=rusqlite::Connection::open(last.state.join("wps-sync.db"))?;
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            INSERT INTO wps_meta VALUES('remote_delete_intent_v1','incomplete')")?;
        let error=reg.prepare_uninstall().unwrap_err();
        assert!(format!("{error:#}").contains("decode pending WPS file deletion"),"{error:#}");
        unchanged()?;
        db.execute_batch("DELETE FROM wps_meta")?;
        drop(db);
        reg.prepare_uninstall()?;
        assert!(reg.list()?.iter().all(|r|!r.cloud));
        for r in &records{assert_eq!(fs::read_to_string(r.root.join("keep"))?,r.profile);}
        Ok(())
    }
    #[test]
    fn existing_workspace_lock_qualification_retains_and_rejects_hardlink(){
        let t=tempfile::tempdir().unwrap();
        let reg=legacy_registry(t.path().join("registry"));
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();reg.register("fixture",&root,&state,"wps",false).unwrap();
        let record=reg.list().unwrap().pop().unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        let work=record.root.join(crate::model::WORK);fs::create_dir(&work).unwrap();
        let a=work.join("instance.lock");let b=record.state.join("instance.lock");
        File::create(&a).unwrap();File::create(&b).unwrap();
        let held=Registry::existing_workspace_locks(&record).unwrap();
        assert_eq!(held.len(),2);assert!(Registry::existing_workspace_locks(&record).is_err());
        drop(held);
        let database=record.state.join("wps-sync.db");
        assert!(!database.exists(),"checking locks must not create a missing index");
        let db=rusqlite::Connection::open(&database).unwrap();
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_local_restore_verified_v1(path TEXT)").unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        db.execute_batch("DROP TABLE wps_local_restore_verified_v1;
            INSERT INTO wps_meta VALUES('remote_delete_intent_v1','incomplete')").unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        db.execute_batch("DELETE FROM wps_meta WHERE key='remote_delete_intent_v1'").unwrap();
        drop(db);
        assert_eq!(Registry::existing_workspace_locks(&record).unwrap().len(),2);
        let alias=work.join("owned-lock-alias");fs::hard_link(&a,&alias).unwrap();
        assert!(Registry::existing_workspace_locks(&record).is_err());
        assert_eq!(fs::metadata(&a).unwrap().len(),0);assert_eq!(fs::metadata(&alias).unwrap().len(),0);
        fs::remove_file(&alias).unwrap(); // only the synthetic alias just created above
        assert_eq!(Registry::existing_workspace_locks(&record).unwrap().len(),2);
    }
}
#[cfg(test)]
mod retirement_cloud_pending_tests{
    use super::*;
    #[test]
    fn retired_cloud_pending_cannot_start_or_be_adopted(){
        let t=tempfile::tempdir().unwrap();let reg=legacy_registry(t.path().join("registry"));
        let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root).unwrap();
        reg.register("fixture",&root,&state,"wps",true).unwrap();
        fs::write(root.join("ordinary"),b"retained").unwrap();
        reg.retire_with_policy("fixture",&root,&state,true,|_|Ok(())).unwrap();
        let reopened=legacy_registry(reg.directory.clone());
        assert_eq!(reopened.retirement_status("fixture").unwrap(),"retired_pending");
        assert!(reopened.admit_desktop_profile("fixture").is_err());
        assert!(reopened.admit_desktop_auxiliary("fixture").is_err());
        assert!(reopened.register("fixture",&root,&state,"wps",true).is_err());
        assert!(reopened.select(&root.join("ordinary")).is_err());
        let record=reopened.list().unwrap().pop().unwrap();
        assert!(record.is_retired()&&record.cleanup_pending()&&record.cloud);
        #[cfg(windows)]
        {
            let file=reg.directory.join("fixture.json");
            let before=fs::read(&file).unwrap();
            let error=reopened.prepare_uninstall().expect_err("uninstall lost pending recovery");
            assert!(format!("{error:#}").contains("workspace recovery pending"),"{error:#}");
            assert_eq!(fs::read(file).unwrap(),before);
        }
        assert_eq!(fs::read(root.join("ordinary")).unwrap(),b"retained");
    }
}
#[cfg(all(test,windows))]
#[path="workspaces/unstarted_retirement_tests.rs"]
mod unstarted_retirement_tests;
