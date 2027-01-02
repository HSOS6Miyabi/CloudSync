//! Opt-in immutable additions. No replace or delete path. If the process
//! stops between the exclusive rename and SQLite commit, the next pass
//! rechecks both byte streams before adopting the unindexed equal pair.
use super::*;

#[cfg(not(windows))]
impl Direct {
    pub(super) fn discover_additions(&self, _: &Rules) -> Result<()> {
        anyhow::bail!("Direct additions requires Windows")
    }
}

#[cfg(windows)]
struct Addition {
    path:String,
    is_dir:bool,
    target:std::path::PathBuf,
    parents:Vec<File>,
    key:String,
    indexed:bool,
    local:Entry,
}

#[cfg(windows)]
struct Completed {
    job:Addition, entry:Entry, stamp:Stat, _held:Option<File>,
    progress:Option<cloudsync_base::transfer::FileProgress>,
}

#[cfg(windows)]
impl Direct {
    pub(super) fn discover_additions(&self, rules: &Rules) -> Result<()> {
        use std::collections::{BTreeMap, BTreeSet};
        let mut todo = vec!["files".to_owned()];
        let mut paths = BTreeMap::new();
        // Traversal-only remote directories may be needed as structural local
        // parents. They are never additions/baseline/transfer targets.
        let mut traversal_only = BTreeSet::new();
        let mut names = BTreeSet::new();
        while let Some(dir) = todo.pop() {
            for (child, is_dir) in self.store.direct_list_children(&dir)? {
                let p = child
                    .strip_prefix("files/")
                    .context("outside Direct namespace")?;
                ensure!(model::valid_path(p), "invalid remote addition path");
                if !rules.may_scan(p, is_dir) {
                    continue;
                }
                ensure!(
                    !p.split('/')
                        .any(|part| part.to_ascii_lowercase().starts_with(".cloudsync-upload-")),
                    "unsettled remote upload stage"
                );
                ensure!(
                    names.insert(p.to_lowercase()),
                    "ambiguous remote addition: {p}"
                );
                ensure!(
                    names.len() <= 100_000,
                    "Direct additions discovery limit exceeded"
                );
                if !rules.excludes(p) {
                    paths.insert(p.to_owned(), is_dir);
                } else if is_dir && rules.scope(p) == cloudsync_base::allow_roots::Scope::TraverseOnly {
                    traversal_only.insert(p.to_owned());
                }
                if is_dir {
                    todo.push(child);
                }
            }
        }
        // Detect missing remote baselines before any local publication.
        let mut query = self
            .db
            .db
            .prepare("SELECT path FROM direct_files WHERE NOT cloudsync_excluded(path)")?;
        for row in query.query_map([], |r| r.get::<_, String>(0))? {
            let p = row?;
            ensure!(
                paths.contains_key(&p),
                "Direct additions remote removal: {p}"
            );
        }
        drop(query);
        let mut pool = cloudsync_base::transfer::FileBatches::default();
        let limit=if self.file_capabilities().files {cloudsync_base::transfer::limits().files}else{1};
        let mut queue=Vec::new();
        for (p, is_dir) in paths {
            // Structural ancestors are prepared and committed before their children.
            if is_dir { self.receive_additions(&mut queue,&mut pool)?; }
            if let Some(job)=self.prepare_addition(&p, is_dir, rules, &traversal_only)? {
                queue.push(job);
                if is_dir || queue.len()==limit { self.receive_additions(&mut queue,&mut pool)?; }
            }
        }
        self.receive_additions(&mut queue,&mut pool)
    }

    fn receive_additions(&self, jobs:&mut Vec<Addition>, pool:&mut cloudsync_base::transfer::FileBatches)->Result<()> {
        if jobs.is_empty(){return Ok(())}
        let stores = jobs.len()>1;
        let batch=std::mem::take(jobs).into_iter().map(|job| {
            let store=if stores {self.store.file_worker()} else {self.store.clone()};
            (store,job)
        }).collect();
        let workspace=&self.w;
        let results=pool.run(batch, |(store,job)| Self::receive_one(workspace,&store,job))?;
        let mut failure = None;
        for result in results {
            if let Err(e)=result.and_then(|done|self.commit_addition(done)){failure.get_or_insert(e);}
        }
        failure.map_or(Ok(()),Err)
    }

    fn prepare_addition(
        &self, p: &str, is_dir: bool, rules: &Rules,
        traversal_only: &std::collections::BTreeSet<String>,
    ) -> Result<Option<Addition>> {
        ensure!(model::valid_path(p) && !rules.excludes(p), "unselected Direct addition");
        // Qualify the selected target before creating any missing structure.
        // The actual selected entry remains separately checked by its normal
        // content/type and commit gates below.
        let target = self.w.path(p)?;
        let mut parents = vec![
            model::ordinary_directory_lease(&self.w.root)?,
            model::ordinary_directory_lease(&self.w.work)?,
        ];
        let mut prefix = String::new();
        for part in p.split('/').take(p.matches('/').count()) {
            if !prefix.is_empty() { prefix.push('/'); }
            prefix.push_str(part);
            let parent = self.w.path(&prefix)?;
            match fs::symlink_metadata(&parent) {
                Ok(m) => {
                    use std::os::windows::fs::MetadataExt;
                    ensure!(m.is_dir() && !m.file_type().is_symlink() && m.file_attributes() & 0x441400 == 0,
                        "Direct additions structural parent occupied or nonordinary");
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Selected ancestors should have been processed first by
                    // the ordered discovery map. Only an observed traversal-
                    // only remote directory may acquire a structural local
                    // counterpart here; never adopt an excluded baseline.
                    ensure!(traversal_only.contains(&prefix)
                        && rules.scope(&prefix) == cloudsync_base::allow_roots::Scope::TraverseOnly,
                        "Direct additions missing qualified structural parent");
                    ensure!(self.store.stat_dir_or_file(&Self::remote_path(&prefix))?
                        .is_some_and(|s| !s.file), "Direct additions remote structural parent changed");
                    self.w.verify()?;
                    // Single directory creation, no replacement or implicit
                    // acceptance of an already-exists race. If a later check
                    // fails, retain the empty structure; never delete it.
                    fs::create_dir(&parent)?;
                    cloudsync_base::model::sync_dir(parent.parent().context("Direct structural parent ancestry")?)?;
                }
                Err(e) => return Err(e.into()),
            }
            let lease = model::ordinary_directory_lease(&parent)?;
            use std::os::windows::{io::AsRawHandle,fs::MetadataExt,ffi::OsStringExt};
            let md = lease.metadata()?;
            ensure!(md.is_dir() && md.file_attributes() & 0x441400 == 0,
                "Direct additions structural parent lease nonordinary");
            let mut name = vec![0u16;32768];
            let n = unsafe { windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW(
                lease.as_raw_handle() as _,name.as_mut_ptr(),name.len() as u32,0) } as usize;
            ensure!(n > 0 && n < name.len()
                && std::path::PathBuf::from(std::ffi::OsString::from_wide(&name[..n])) == parent
                && parent.canonicalize()? == parent, "Direct additions structural parent name changed");
            parents.push(lease);
        }
        let key = Self::remote_path(p);
        let old: Option<String> = self
            .db
            .db
            .query_row("SELECT entry FROM direct_files WHERE path=?1", [p], |row| {
                row.get(0)
            })
            .optional()?;
        let old: Option<Entry> = old.map(|s| serde_json::from_str(&s)).transpose()?;
        if self.mode == DirectMode::LocalUpdates && !is_dir {
            if let Some(previous) = &old {
                self.update_local_pair(p,previous, |_| Ok(()))?;
                return Ok(None);
            }
        }
        let local = self.w.inspect(p, None, true)?;
        if let Some(previous) = &old {
            ensure!(
                previous.same(&local),
                "Direct additions local edit or removal: {p}"
            );
        }
        Ok(Some(Addition{path:p.to_owned(),is_dir,target,parents,key,indexed:old.is_some(),local}))
    }

    fn receive_one(workspace:&Workspace, store:&Store, mut job:Addition) -> Result<Completed> {
        use cloudsync_base::managed_local_security as security;
        use std::io::{Seek, SeekFrom};
        let p=job.path.as_str();
        let mut progress = None;
        let (target,is_dir,key,local,parents)=(&job.target,job.is_dir,job.key.as_str(),&job.local,&mut job.parents);
        let stamp = store
            .stat_dir_or_file(key)?
            .context("remote addition disappeared")?;
        ensure!(stamp.file != is_dir, "remote addition type changed: {p}");
        let mut held = None;
        let entry = if is_dir {
            ensure!(
                !local.exists() || local.kind == "dir",
                "Direct additions type conflict: {p}"
            );
            if !local.exists() {
                fs::create_dir(target)?;
            }
            parents.push(model::ordinary_directory_lease(target)?);
            Entry::directory()
        } else if local.exists() {
            ensure!(
                local.kind == "file" && local.size == stamp.size,
                "Direct additions conflict: {p}"
            );
            let actual = store
                .copy_full_checked(key, stamp.size, &mut std::io::sink())?;
            ensure!(
                actual.digest == local.hash,
                "Direct additions content conflict: {p}"
            );
            held = Some(workspace.hold_ordinary_publish_readback(p, &local, &local)?);
            local.clone()
        } else {
            let path = workspace.work.join(format!("direct-add-{}", model::new_id()));
            let mut stage = security::open_move_locked(&path, true)?;
            let prepared = (|| -> Result<Entry> {
                let mut transfer = cloudsync_base::transfer::FileProgress::start(&workspace.root, p, false, stamp.size, None);
                let received = store.copy_full_checked(key, stamp.size, &mut transfer.writer(&mut stage))?;
                progress = Some(transfer);
                stage.sync_all()?;
                stage.seek(SeekFrom::Start(0))?;
                let readback = cloudsync_base::ordinary_file::copy_checked(
                    &mut stage,
                    &mut std::io::sink(),
                    stamp.size,
                )?;
                ensure!(
                    received == readback && received.size == stamp.size,
                    "Direct addition stage changed"
                );
                // Also re-read providers without an immutable generation token.
                ensure!(
                    store
                        .copy_full_checked(key, stamp.size, &mut std::io::sink())?
                        == received,
                    "remote addition changed while staging"
                );
                ensure!(
                    store.stat(key)?.as_ref() == Some(&stamp),
                    "remote addition metadata changed"
                );
                workspace.verify()?;
                Ok(Entry {
                    kind: "file".into(),
                    size: received.size,
                    hash: received.digest,
                    ..Entry::default()
                })
            })();
            let entry = match prepared {
                Ok(e) => e,
                Err(e) => {
                    security::delete_locked(&stage)?;
                    return Err(e);
                }
            };
            // No pathname cleanup on an uncertain rename. Keep the same
            // exclusive handle through the local database transaction.
            security::rename_locked(&stage, target)?;
            held = Some(stage);
            entry
        };
        Ok(Completed{job,entry,stamp,_held:held,progress})
    }

    fn commit_addition(&self,done:Completed)->Result<()> {
        let Completed{job,entry,stamp,_held,progress}=done;
        let p=job.path.as_str();
        let key=job.key.as_str();
        if !job.indexed {
            ensure!(
                self.store.stat_dir_or_file(&key)?.as_ref() == Some(&stamp),
                "remote addition changed before commit"
            );
            self.w.verify()?;
            let shard = model::prefix(p) as i64;
            let tx = self.db.db.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO direct_files(path,shard,entry,stamp) VALUES(?1,?2,?3,?4)",
                params![
                    p,
                    shard,
                    serde_json::to_string(&entry.wire())?,
                    serde_json::to_string(&stamp)?
                ],
            )?;
            tx.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)", [shard])?;
            tx.execute("DELETE FROM client_pending WHERE path=?1", [p])?;
            tx.commit()?;
        }
        drop(_held);
        drop(job.parents);
        if let Some(progress) = progress {progress.complete();}
        Ok(())
    }
}

#[cfg(all(test,windows))]
mod tests {
    use super::*;
    use cloudsync_base::allow_roots::{LocalPolicyStore,Outcome,Proposal,Selection};
    #[test]
    #[ignore="requires independently qualified private NTFS TEMP; synthetic Local destination only"]
    fn direct_additions_selected_remote_child_creates_only_structural_ancestors()->Result<()> {
        let mut t=tempfile::Builder::new().prefix("cs-direct-selection-additions-").tempdir()?;
        t.disable_cleanup(true);
        let root=t.path().join("root");
        let state=t.path().join("state");
        let remote=t.path().join("remote");
        fs::create_dir(&root)?;
        let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([
            ("root".into(),remote.to_str().context("fixture path")?.into())
        ]),credentials:Default::default()};
        let open=|initialize|Direct::open_additions(&root,&state,&cfg,initialize,
            Direct::preflight_index(&root,&state,initialize)?);
        let mut d=open(true)?;
        let binding=d.selection_binding().clone();
        let selection=LocalPolicyStore::open(state.clone(),binding.clone()).unwrap();
        assert_eq!(selection.apply(0,&binding,Proposal::Replace(Selection::Only(vec![
            "outer/middle/selected".into(),"blocked/selected".into()
        ]))).unwrap(),Outcome::Committed(1));
        let owner=fs::read(remote.join(OWNER))?;
        fs::create_dir_all(remote.join("files/outer/middle/selected"))?;
        fs::write(remote.join("files/outer/middle/selected/in.txt"),b"selected incoming")?;
        fs::write(remote.join("files/outer/middle/excluded.txt"),b"remote excluded sibling")?;
        assert!(!root.join("outer").exists());
        d.sync(true)?;
        assert_eq!(fs::read(root.join("outer/middle/selected/in.txt"))?,b"selected incoming");
        assert!(!root.join("outer/middle/excluded.txt").exists());
        let rows=|d:&Direct|->Result<Vec<String>>{
            let mut q=d.db.db.prepare("SELECT path FROM direct_files ORDER BY path")?;
            let rows=q.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
            Ok(rows)
        };
        let baseline=vec!["outer/middle/selected".to_owned(),"outer/middle/selected/in.txt".to_owned()];
        assert_eq!(rows(&d)?,baseline);
        let absent:u64=d.db.db.query_row("SELECT COUNT(*) FROM client_entries WHERE scope=2 AND path IN('outer','outer/middle')",[],|r|r.get(0))?;
        assert_eq!(absent,0);
        fs::write(root.join("outer/middle/local-excluded.txt"),b"local excluded sibling")?;
        drop(d);
        let mut d=open(false)?;
        d.sync(true)?;
        assert_eq!(rows(&d)?,baseline);
        assert!(!remote.join("files/outer/middle/local-excluded.txt").exists());
        assert_eq!(fs::read(root.join("outer/middle/local-excluded.txt"))?,b"local excluded sibling");
        assert_eq!(fs::read(remote.join("files/outer/middle/excluded.txt"))?,b"remote excluded sibling");
        // A structural name occupied by an ordinary file stays untouched.
        fs::create_dir_all(remote.join("files/blocked/selected"))?;
        fs::write(remote.join("files/blocked/selected/in.txt"),b"blocked remote")?;
        fs::write(root.join("blocked"),b"retain occupied local parent")?;
        assert!(d.sync(true).is_err());
        assert_eq!(fs::read(root.join("blocked"))?,b"retain occupied local parent");
        assert_eq!(fs::read(remote.join("files/blocked/selected/in.txt"))?,b"blocked remote");
        assert_eq!(rows(&d)?,baseline);
        assert_eq!(fs::read(remote.join(OWNER))?,owner);
        println!("DIRECT_ADDITIONS_SELECTED_STRUCTURAL_ANCESTORS_PASS");
        Ok(())
    }
}