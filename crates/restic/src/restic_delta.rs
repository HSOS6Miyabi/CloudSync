//! Archive changed source paths and replace only their ancestor trees.
use super::*;
use rc::{repofile::{Tree,NodeType},TreeId};
use std::{collections::{BTreeMap,BTreeSet},ffi::OsStr};

#[derive(Default)]
struct Plan { complete:bool, directory:bool, children:BTreeMap<String,Plan> }
impl Plan {
    fn add(&mut self,path:&str,directory:bool) {
        let mut current=self;
        for part in path.split('/') {
            if current.complete{return}
            current=current.children.entry(part.into()).or_default();
        }
        current.complete=true;current.directory=directory;current.children.clear();
    }
}
struct Merger<'a,'b> {
    repo:&'a Repository<IndexedFullStatus>,writer:&'a mut tree_writer::TreeWriter<'b>,rules:&'a Rules,
}
impl Merger<'_,'_> {
    fn nodes(&self,id:Option<TreeId>)->Result<BTreeMap<String,Node>> {
        let mut nodes=BTreeMap::new();
        if let Some(id)=id {
            for node in self.repo.get_tree(&id)?.nodes {
                let name=node.name().to_str().context("non-UTF8 repository name")?.to_owned();
                ensure!(nodes.insert(name,node).is_none(),"duplicate repository tree name");
            }
        }
        Ok(nodes)
    }
    fn save(&mut self,nodes:BTreeMap<String,Node>,old:Option<TreeId>,new:Option<TreeId>)->Result<TreeId> {
        let mut folded=BTreeSet::new();
        for name in nodes.keys(){ensure!(folded.insert(name.to_lowercase()),"case collision in repository tree: {name}");}
        let tree=Tree{nodes:nodes.into_values().collect()};
        self.writer.add_if_new(&tree,old,new)
    }
    fn directory(&mut self,old:Option<TreeId>,new:Option<TreeId>,plan:&Plan,prefix:&str)->Result<TreeId> {
        let mut before=self.nodes(old)?;
        let mut after=self.nodes(new)?;
        for (name,change) in &plan.children {
            let path=if prefix.is_empty(){name.clone()}else{format!("{prefix}/{name}")};
            let node=self.entry(before.remove(name),after.remove(name),change,&path)?;
            if let Some(node)=node{before.insert(name.clone(),node);}
        }
        self.save(before,old,new)
    }
    fn entry(&mut self,old:Option<Node>,mut new:Option<Node>,plan:&Plan,path:&str)->Result<Option<Node>> {
        let relative=path.strip_prefix("workspace/").unwrap_or("");
        if !relative.is_empty()&&self.rules.excludes(relative){return Ok(old)}
        if plan.complete&&plan.directory&&new.is_none(){
            new=Some(Node::new_node(OsStr::new(path.rsplit('/').next().unwrap()),NodeType::Dir,Default::default()));
        }
        if plan.complete{return self.complete(old,new,relative)}
        let old_id=old.as_ref().filter(|node|node.is_dir()).and_then(|node|node.subtree);
        let new_id=new.as_ref().filter(|node|node.is_dir()).and_then(|node|node.subtree);
        ensure!(old.as_ref().is_none_or(|node|node.is_dir())&&new.as_ref().is_none_or(|node|node.is_dir()),"directory type changed during incremental backup: {path}");
        let mut node=old.or(new).unwrap_or_else(||Node::new_node(OsStr::new(path.rsplit('/').next().unwrap()),NodeType::Dir,Default::default()));
        node.subtree=Some(self.directory(old_id,new_id,plan,path)?);
        Ok(Some(node))
    }
    fn complete(&mut self,old:Option<Node>,new:Option<Node>,relative:&str)->Result<Option<Node>> {
        if self.rules.excludes(relative){return Ok(old)}
        let old_dir=old.as_ref().is_some_and(Node::is_dir);
        let new_dir=new.as_ref().is_some_and(Node::is_dir);
        if !old_dir&&!new_dir{return Ok(new)}
        let old_id=old.as_ref().filter(|node|node.is_dir()).and_then(|node|node.subtree);
        let new_id=new.as_ref().filter(|node|node.is_dir()).and_then(|node|node.subtree);
        if old_id.is_some()&&old_id==new_id{return Ok(new.or(old))}
        let before=self.nodes(old_id)?;
        let mut after=self.nodes(new_id)?;
        let mut retained=false;
        for (name,previous) in before {
            let path=if relative.is_empty(){name.clone()}else{format!("{relative}/{name}")};
            let next=after.remove(&name);
            let merged=if self.rules.excludes(&path){retained=true;Some(previous)}
                else if previous.is_dir()||next.as_ref().is_some_and(Node::is_dir){self.complete(Some(previous),next,&path)?}
                else{next};
            if let Some(merged)=merged{after.insert(name,merged);}
        }
        if !new_dir {
            if after.is_empty(){return Ok(new)}
            ensure!(new.is_none(),"excluded descendants conflict with file replacement: {relative}");
            retained=true;
        }
        if new.is_none()&&!retained&&after.is_empty(){return Ok(None)}
        let mut node=if new_dir{new.unwrap()}else{old.context("missing directory metadata")?};
        node.subtree=Some(self.save(after,old_id,new_id)?);
        Ok(Some(node))
    }
}

pub fn backup_changed(w:&Workspace,config:&Config,label:&str,session:SharedSession,base:&str,paths:&BTreeMap<String,bool>)->Result<Option<Snapshot>> {
    w.verify()?;
    ensure!(!label.is_empty()&&label.len()<=256&&model::valid_hash(base),"invalid incremental repository backup");
    if paths.is_empty(){return Ok(None)}
    let rules=Rules::read(&w.state)?;
    let mut selected=BTreeMap::new();
    for path in paths.keys(){
        ensure!(model::valid_path(path),"invalid changed source path");
        if rules.excludes(path)||path.match_indices('/').any(|(at,_)|selected.contains_key(&path[..at])){continue}
        let full=w.path(path)?;
        let metadata=match fs::symlink_metadata(&full){Ok(value)=>Some(value),Err(error) if error.kind()==std::io::ErrorKind::NotFound=>None,Err(error)=>return Err(error.into())};
        if let Some(metadata)=&metadata {ensure!(!metadata.file_type().is_symlink()&&(metadata.is_dir()||metadata.is_file()),"unsupported changed source entry");}
        selected.insert(path.clone(),(full,metadata.map(|value|value.is_dir())));
    }
    if selected.is_empty(){return Ok(None)}
    let store=checked_session_store(config,&session)?;store.check_disjoint(&w.root,&w.state)?;
    let (authentication,repository_id)={let session=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;(CachedCredentials::new(session.repo.key()),session.repository_id())};
    let pending=Arc::new(Mutex::new(None));
    let mut be=backend(config,store.clone())?;be.pending=Some(pending.clone());
    let health=be.health.clone();
    let repo=repository(be,Some(&w.state.join("restic-cache")))?.open(&authentication.0)?;
    ensure!(repo.config().id.to_hex().as_str()==repository_id,"repository replaced");
    let _access=operation_lock(&store,false)?;
    repo.verify_current_config()?;
    let writer_lock=store.lock("cloudsync/writer.lock")?;
    let native=restic_lock::Lock::acquire_with(store.clone(),repo.key(),repo.repository_hash_algorithm(),false,health,_access,Some(writer_lock))?;
    let repo=repo.to_indexed()?;
    let original=repo.get_snapshot_from_str(base,|_|true)?;
    let verify_head=||->Result<()>{
        let head=repo.get_matching_snapshots(|snapshot|snapshot.label==label)?.into_iter().max_by(|a,b|a.time.cmp(&b.time).then_with(||a.id.cmp(&b.id)));
        ensure!(head.is_some_and(|head|head.id==original.id),"repository head changed; refresh workspace before publishing");Ok(())
    };
    verify_head()?;
    let held=HeldFiles::new(Some(session.clone()),Some((base,"workspace")),label,||anyhow::bail!("repository session unavailable"));
    let mut plan=Plan::default();
    let mut sources=Vec::new();
    for (path,(full,kind)) in &selected{
        plan.add(&format!("workspace/{path}"),*kind==Some(true));
        if kind.is_some(){sources.push(full.clone());}
    }
    let mut snapshot_options=SnapshotOptions::default();snapshot_options.label=Some(label.into());snapshot_options.host=Some(label.into());snapshot_options.command=Some("CloudSync incremental workspace backup".into());
    let mut partial=snapshot_options.to_snapshot()?;
    let verification=Arc::new(Verification::default());
    let partial_tree=if sources.is_empty(){None}else{
        let mut options=BackupOptions::default();options.no_scan=true;options.as_path=Some(PathBuf::from("workspace"));
        // Explicit changed paths may have the same native size/mtime
        // after repeated mapped writes. Never let Rustic skip the body
        // on metadata alone for a dirty local source. Existing clean
        // placeholders remain references, never locally hydrated.
        options.parent_opts.force=true;
        options.excludes.iglobs.push(format!("!{}",model::WORK));
        for path in rules.literals(){options.excludes.iglobs.push(format!("!/{}",escape_glob(path)));}
        for path in rules.globs(){options.excludes.iglobs.push(if path.contains('/'){format!("!/{path}")}else{format!("!{path}")});}
        let source=LocalSource::new(LocalSourceSaveOptions::default(),&options.excludes,&LocalSourceFilterOptions::default(),&sources)?;
        let source=CheckedSource{inner:source,root:w.root.clone(),rules:rules.clone(),verify:verification.clone(),session:Some(session),preserved:None,held:held.clone()};
        partial=repo.archive(&options,&source,partial,std::slice::from_ref(&w.root))?;
        if verification.deferred.load(Ordering::Relaxed)&&!verification.hard.load(Ordering::Relaxed){
            return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())
        }
        ensure!(!verification.failed.load(Ordering::Relaxed),"changed source could not be read consistently");
        if let Some(summary)=&partial.summary{ensure!(summary.total_files_processed==verification.files.load(Ordering::Relaxed),"incomplete incremental archive");}
        pending.lock().map_err(|_|anyhow::anyhow!("snapshot publication unavailable"))?.take();
        Some(partial.tree)
    };
    let mut be=backend(config,store.clone())?;be.pending=Some(pending.clone());
    let refreshed=repository(be,Some(&w.state.join("restic-cache")))?.open(&authentication.0)?.to_indexed()?;
    let mut writer=tree_writer::TreeWriter::new(&store,crypto::Key::new(refreshed.key())?,refreshed.config().version,refreshed.repository_hash_algorithm());
    let mut merger=Merger{repo:&refreshed,writer:&mut writer,rules:&rules};
    let tree=merger.directory(Some(original.tree),partial_tree,&plan,"")?;
    writer.finish()?;
    // Verify the actual local streams even if the candidate tree equals
    // its parent, otherwise the watcher would acknowledge a missed change.
    verification.verify_local_content(true)?;
    if tree==original.tree{return Ok(None)}
    partial.tree=tree;partial.parent=Some(original.id);partial.description=held.description()?;partial.paths=original.paths.clone();
    refreshed.save_snapshots(vec![partial.clone()])?;
    let (path,bytes)=pending.lock().map_err(|_|anyhow::anyhow!("snapshot publication unavailable"))?.take().context("missing incremental snapshot publication")?;
    partial.id=path.strip_prefix("snapshots/").context("invalid snapshot object path")?.parse()?;
    w.verify()?;verify_head()?;native.verify()?;
    let mut snapshot=snapshot(&partial);snapshot.changed_paths=Some(selected.keys().cloned().collect());
    publication::publish(w,&store,refreshed.repository_hash_algorithm(),&repository_id,label,&path,&bytes,&snapshot,Some(Some(base)))?;
    Ok(Some(snapshot))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature="owned-restic-hash-fixture")]
    #[test]
    fn native_blake3_delta_has_no_legacy_tree_address_calls()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");
        fs::create_dir_all(root.join("dir"))?;
        fs::write(root.join("dir/edit"),b"old")?;
        fs::write(root.join("retained"),b"unchanged")?;
        let cfg:Config=serde_json::from_value(serde_json::json!({
            "backend":"local","processor_family":"restic","restic_repository_format":"native_blake3",
            "options":{"root":t.path().join("repo").to_str().unwrap()}
        }))?;
        let pw="owned-native-delta-address-fixture";
        init(&cfg,pw)?;
        let a=backup(&root,&state,&cfg,pw,"native-delta")?.context("missing initial snapshot")?;
        let session=Arc::new(Mutex::new(Session::open(&cfg,pw,None)?));
        let w=Workspace::open(&root,&state)?;
        fs::write(root.join("dir/edit"),b"new")?;
        rc::reset_repository_hash_audit();
        let b=backup_changed(&w,&cfg,"native-delta",session,&a.id,&BTreeMap::from([("dir/edit".into(),false)]))?.context("missing changed snapshot")?;
        acknowledge_publication(&w,&b.id)?;
        drop(w);
        let s=Session::open(&cfg,pw,None)?;
        assert_eq!(s.read_range(&b.id,"workspace/dir/edit",0,3)?,b"new");
        assert_eq!(s.read_range(&b.id,"workspace/retained",0,9)?,b"unchanged");
        drop(s);
        check(&cfg,pw,true)?;
        let audit=rc::repository_hash_audit();
        assert_eq!((audit.sha256_oneshot,audit.sha256_stream,audit.sha256_bytes),(0,0,0));
        assert!(audit.blake3_oneshot>0&&audit.blake3_bytes>0);
        println!("RESTIC-NATIVE-DELTA-HASH sha256=0 b3_oneshot={} b3_stream={} b3_bytes={}",audit.blake3_oneshot,audit.blake3_stream,audit.blake3_bytes);
        Ok(())
    }
    #[test]
    fn incremental_changes_preserve_unobserved_files_and_exclusions(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir_all(root.join("dir")).unwrap();fs::create_dir(root.join("quiet")).unwrap();
        fs::write(root.join("dir/edited"),b"old").unwrap();fs::write(root.join("dir/deleted"),b"delete").unwrap();
        fs::write(root.join("quiet/kept"),b"remote unchanged").unwrap();fs::write(root.join("dir/excluded"),b"protected").unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:BTreeMap::from([("root".into(),temp.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="incremental-test";init_with_cheap_key(&config,password).unwrap();
        let first=backup(&root,&state,&config,password,"incremental").unwrap().unwrap();
        let session=Arc::new(Mutex::new(Session::open(&config,password,None).unwrap()));
        fs::write(root.join("quiet/kept"),b"unobserved local edit").unwrap();
        fs::write(root.join("dir/edited"),b"new").unwrap();fs::remove_file(root.join("dir/deleted")).unwrap();
        fs::write(root.join("added"),b"added").unwrap();fs::create_dir(root.join("empty")).unwrap();
        let w=Workspace::open(&root,&state).unwrap();
        let paths=BTreeMap::from([("dir/edited".into(),false),("dir/deleted".into(),false),("added".into(),false),("empty".into(),true)]);
        let second=backup_changed(&w,&config,"incremental",session.clone(),&first.id,&paths).unwrap().unwrap();
        acknowledge_publication(&w,&second.id).unwrap();
        let next=Session::reopen(&session,&config,None).unwrap();
        assert_eq!(next.read_range(&second.id,"workspace/quiet/kept",0,16).unwrap(),b"remote unchanged");
        assert_eq!(next.read_range(&second.id,"workspace/dir/edited",0,3).unwrap(),b"new");
        assert_eq!(next.read_range(&second.id,"workspace/added",0,5).unwrap(),b"added");
        assert!(next.node(&next.repo.get_snapshot_from_str(&second.id,|_|true).unwrap(),"workspace/dir/deleted").unwrap().is_none());
        assert!(next.node(&next.repo.get_snapshot_from_str(&second.id,|_|true).unwrap(),"workspace/empty").unwrap().unwrap().is_dir());
        *session.lock().unwrap()=next;
        fs::write(state.join("exclusions.txt"),"dir/excluded\n").unwrap();fs::remove_dir_all(root.join("dir")).unwrap();
        let third=backup_changed(&w,&config,"incremental",session.clone(),&second.id,&BTreeMap::from([("dir".into(),true)])).unwrap().unwrap();
        acknowledge_publication(&w,&third.id).unwrap();
        let next=Session::reopen(&session,&config,None).unwrap();
        assert_eq!(next.read_range(&third.id,"workspace/dir/excluded",0,9).unwrap(),b"protected");
        assert!(next.node(&next.repo.get_snapshot_from_str(&third.id,|_|true).unwrap(),"workspace/dir/edited").unwrap().is_none());
        check(&config,password,true).unwrap();
        drop(next);drop(session);
        if std::process::Command::new("restic").arg("version").output().is_ok(){
            let result=std::process::Command::new("restic").args(["-r",config.options["root"].as_str(),"check","--read-data"]).env("RESTIC_PASSWORD",password).output().unwrap();
            assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        }
    }
    #[cfg(windows)]
    #[test]
    fn blocked_delta_source_keeps_complete_old_snapshot_and_retries_release()->Result<()>{
        use std::os::windows::fs::OpenOptionsExt;
        let temp=tempfile::tempdir()?;let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir(&root)?;
        fs::write(root.join("a-held"),b"old a")?;
        fs::write(root.join("z-healthy"),b"old z")?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:BTreeMap::from([("root".into(),temp.path().join("repo").to_str().context("fixture repo")?.into())]),credentials:Default::default()};
        let password="owned-source-deferral-fixture";init(&config,password)?;
        let first=backup(&root,&state,&config,password,"held-delta")?.context("initial snapshot absent")?;
        let session=Arc::new(Mutex::new(Session::open(&config,password,None)?));
        let w=Workspace::open(&root,&state)?;
        fs::write(root.join("a-held"),b"new a source")?;fs::write(root.join("z-healthy"),b"new z source")?;
        let unavailable=fs::OpenOptions::new().read(true).share_mode(0).open(root.join("a-held"))?;
        let paths=BTreeMap::from([("a-held".into(),false),("z-healthy".into(),false)]);
        let error=backup_changed(&w,&config,"held-delta",session.clone(),&first.id,&paths).err().context("incomplete source snapshot must not publish")?;
        ensure!(cloudsync_base::upload_source::is_deferred(error.as_ref()),"native source wait was converted to hard error: {error:#}");
        let next=Session::reopen(&session,&config,None)?;
        assert_eq!(next.latest("held-delta")?.as_deref(),Some(first.id.as_str()));
        assert_eq!(next.read_range(&first.id,"workspace/a-held",0,5)?,b"old a");
        drop(unavailable);*session.lock().unwrap()=next;
        let second=backup_changed(&w,&config,"held-delta",session.clone(),&first.id,&paths)?.context("released sources not backed up")?;
        acknowledge_publication(&w,&second.id)?;
        let after=Session::reopen(&session,&config,None)?;
        assert_eq!(after.read_range(&second.id,"workspace/a-held",0,12)?,b"new a source");
        assert_eq!(after.read_range(&second.id,"workspace/z-healthy",0,12)?,b"new z source");
        Ok(())
    }
    #[ignore="needs the program restic"]
    #[test]
    fn incremental_archive_preserves_version_one_repository_format(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir(&root).unwrap();fs::write(root.join("a"),b"before").unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:BTreeMap::from([("root".into(),temp.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="version-one-test";
        let initialized=std::process::Command::new("restic").args(["-r",config.options["root"].as_str(),"init","--repository-version","1"]).env("RESTIC_PASSWORD",password).output().unwrap();
        assert!(initialized.status.success(),"{}",String::from_utf8_lossy(&initialized.stderr));
        let first=backup(&root,&state,&config,password,"version-one").unwrap().unwrap();
        fs::write(root.join("a"),b"after").unwrap();
        let session=Arc::new(Mutex::new(Session::open(&config,password,None).unwrap()));
        let w=Workspace::open(&root,&state).unwrap();
        let second=backup_changed(&w,&config,"version-one",session.clone(),&first.id,&BTreeMap::from([("a".into(),false)])).unwrap().unwrap();
        acknowledge_publication(&w,&second.id).unwrap();
        let next=Session::reopen(&session,&config,None).unwrap();
        assert_eq!(next.repo.config().version,1);
        assert_eq!(next.read_range(&second.id,"workspace/a",0,5).unwrap(),b"after");
        drop(next);drop(session);check(&config,password,true).unwrap();
        if std::process::Command::new("restic").arg("version").output().is_ok(){
            let result=std::process::Command::new("restic").args(["-r",config.options["root"].as_str(),"check","--read-data"]).env("RESTIC_PASSWORD",password).output().unwrap();
            assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stderr));
        }
    }

}
