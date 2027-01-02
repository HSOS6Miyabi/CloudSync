use cloudsync::{direct::Direct,model::{Entries,Workspace,WORK,INTERNAL_INDEX},remote_store::Config};
use std::{collections::BTreeMap,fs};

#[test]
fn reserved_internal_index_requires_ownership_and_rejects_unrelated_overlap(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");
    fs::create_dir(&root).unwrap();
    let wrong=root.join("ordinary").join("index");
    assert!(Workspace::open(&root,&wrong).is_err());
    assert!(!wrong.exists(),"rejected overlap must not create a user directory");
    let work=root.join(WORK);
    let state=work.join(INTERNAL_INDEX);
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("user-owned-file"),b"keep").unwrap();
    assert!(Workspace::open(&root,&state).is_err());
    assert_eq!(fs::read(state.join("user-owned-file")).unwrap(),b"keep");
    assert!(!state.join(".cloudsync-index-v1").exists());
    // An unrelated external state remains valid and is never moved.
    let external=t.path().join("external-state");
    let workspace=Workspace::open(&root,&external).unwrap();
    fs::write(workspace.state.join("old-index"),b"unchanged").unwrap();
    assert_eq!(workspace.state,external.canonicalize().unwrap());
    drop(workspace);
    assert_eq!(fs::read(external.join("old-index")).unwrap(),b"unchanged");
}

#[test]
fn internal_index_remains_local_across_scans_and_real_direct_file_operations(){
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");
    let remote=t.path().join("remote");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&remote).unwrap();
    let state=root.join(WORK).join(INTERNAL_INDEX);
    {
        let w=Workspace::open(&root,&state).unwrap();
        fs::write(w.state.join("local-only"),b"private test data").unwrap();
        fs::write(root.join("normal.bin"),b"normal").unwrap();
        let scanned=w.scan(&Entries::new(),true).unwrap();
        assert_eq!(scanned.len(),1);
        assert!(scanned.contains_key("normal.bin"));
        #[cfg(windows)]{
            use std::os::windows::fs::MetadataExt;
            assert_eq!(fs::metadata(&w.work).unwrap().file_attributes()&2,2);
            assert_eq!(fs::metadata(&w.state).unwrap().file_attributes()&2,2);
        }
    }
    let config=Config{
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend:"local".into(),
        options:BTreeMap::from([("root".into(),remote.to_string_lossy().into_owned())]),
        credentials:BTreeMap::new(),
    };
    let err=Direct::open(&root,&state,&config,true,false,true).err().expect("must retain historical state");
    assert_eq!(err.root_cause().to_string(),"Direct index missing from nonempty historical state; original retained");
    assert_eq!(fs::read(state.join("local-only")).unwrap(),b"private test data");
    assert!(!state.join("direct.db").exists());
    assert!(fs::read_dir(&remote).unwrap().next().is_none());

    // Initialize a fresh workspace before adding private index contents.
    let root=t.path().join("fresh");
    fs::create_dir(&root).unwrap();
    let state=root.join(WORK).join(INTERNAL_INDEX);
    fs::write(root.join("normal.bin"),b"normal").unwrap();
    let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();
    fs::write(state.join("local-only"),b"private test data").unwrap();
    d.sync(true).unwrap();
    assert_eq!(fs::read(remote.join("files/normal.bin")).unwrap(),b"normal");
    assert!(!remote.join("files").join(WORK).exists());
    // Simulate a pre-existing remote item with the reserved name. It is not
    // in the owned file index and must not be renamed or deleted.
    let protected=remote.join("files").join(WORK);
    fs::create_dir(&protected).unwrap();
    fs::write(protected.join("remote-user-data"),b"keep remote").unwrap();
    fs::write(state.join("local-only"),b"changed test data").unwrap();
    fs::create_dir(root.join("folder")).unwrap();
    fs::copy(root.join("normal.bin"),root.join("folder/copied.bin")).unwrap();
    d.sync(true).unwrap();
    assert_eq!(fs::read(remote.join("files/folder/copied.bin")).unwrap(),b"normal");
    #[cfg(not(windows))]
    let read_state=||{
        let db=rusqlite::Connection::open_with_flags(state.join("direct.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let mut q=db.prepare("SELECT path,shard,entry,stamp FROM direct_files ORDER BY path").unwrap();
        let baseline=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        let mut q=db.prepare("SELECT path FROM client_pending ORDER BY path").unwrap();
        let pending=q.query_map([],|r|r.get::<_,String>(0)).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
        (baseline,pending)
    };
    #[cfg(not(windows))]
    let (before,pending)=read_state();
    #[cfg(not(windows))]
    assert!(pending.is_empty());
    fs::rename(root.join("folder/copied.bin"),root.join("renamed.bin")).unwrap();
    fs::remove_dir(root.join("folder")).unwrap();
    #[cfg(windows)]{
        d.sync(true).unwrap();
        assert!(!remote.join("files/folder").exists());
    }
    #[cfg(not(windows))]{
        // POSIX Local has no qualified identity-bound deletion. The sorted old
        // folder is encountered before publishing the new name; retain all bytes.
        let err=d.sync(true).unwrap_err();
        assert_eq!(err.root_cause().to_string(),"Direct identity-bound delete unavailable for this backend; preserve object and pending baseline");
        assert_eq!(fs::read(remote.join("files/folder/copied.bin")).unwrap(),b"normal");
        assert_eq!(fs::read(root.join("renamed.bin")).unwrap(),b"normal");
        assert!(!remote.join("files/renamed.bin").exists());
        assert_eq!(fs::read(protected.join("remote-user-data")).unwrap(),b"keep remote");
        assert!(!protected.join(INTERNAL_INDEX).exists());
        let (after,pending)=read_state();
        assert_eq!(after,before);
        assert!(pending.iter().any(|p|p=="folder"));
        assert!(pending.iter().any(|p|p=="renamed.bin"));
        drop(d);
        // Disable deletion explicitly, reopen the same owned index and verify
        // the new upload without pretending the old version was deleted.
        d=Direct::open(&root,&state,&config,false,false,false).unwrap();
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/folder/copied.bin")).unwrap(),b"normal");
        let (retained,pending)=read_state();
        assert!(pending.is_empty());
        assert!(before.iter().all(|row|retained.contains(row)));
        assert!(retained.iter().any(|row|row.0=="renamed.bin"));
    }
    assert_eq!(fs::read(remote.join("files/renamed.bin")).unwrap(),b"normal");
    assert_eq!(fs::read(protected.join("remote-user-data")).unwrap(),b"keep remote");
    assert!(!protected.join(INTERNAL_INDEX).exists());
    drop(d);
    let w=Workspace::open(&root,&state).unwrap();
    assert_eq!(fs::read(w.state.join("local-only")).unwrap(),b"changed test data");
    assert!(w.verify().is_ok());
}



#[cfg(windows)]
#[test]
fn windows_reparse_work_or_index_is_rejected_before_touching_target(){
    use std::process::Command;
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("workspace");
    let target=t.path().join("outside");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("unchanged"),b"outside").unwrap();
    let work=root.join(WORK);
    let make_junction=|link:&std::path::Path|{
        let output=Command::new("cmd.exe").args(["/D","/C","mklink","/J"])
            .arg(link).arg(&target).output().unwrap();
        assert!(output.status.success(),"could not create isolated test junction");
    };
    make_junction(&work);
    assert!(Workspace::open(&root,&work.join(INTERNAL_INDEX)).is_err());
    assert!(!target.join(INTERNAL_INDEX).exists());
    assert_eq!(fs::read(target.join("unchanged")).unwrap(),b"outside");
    fs::remove_dir(&work).unwrap(); // Remove the junction, never its target.
    fs::create_dir(&work).unwrap();
    let state=work.join(INTERNAL_INDEX);
    make_junction(&state);
    assert!(Workspace::open(&root,&state).is_err());
    assert!(!target.join(".cloudsync-index-v1").exists());
    assert_eq!(fs::read(target.join("unchanged")).unwrap(),b"outside");
    fs::remove_dir(&state).unwrap();
}



#[test]
fn native_client_and_server_internal_indexes_are_not_in_sync_namespace(){
    use cloudsync::{client::Client,server::Server};
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("server");
    let client_root=t.path().join("client");
    fs::create_dir(&root).unwrap();fs::create_dir(&client_root).unwrap();
    let server_state=root.join(WORK).join(INTERNAL_INDEX);
    let client_state=client_root.join(WORK).join(INTERNAL_INDEX);
    let token="native-index-integration-test-token";
    let server=Server::open(&root,&server_state,token.into()).unwrap();
    let thread_server=server.clone();
    let (tx,rx)=std::sync::mpsc::channel();
    let (stop,done)=tokio::sync::oneshot::channel();
    let thread=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        tx.send(format!("http://{}",listener.local_addr().unwrap())).unwrap();
        axum::serve(cloudsync::listener::low_latency(listener),thread_server.router()).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
    }));
    let url=rx.recv().unwrap();
    let mut c=Client::open(&client_root,&client_state,url,token.into(),false).unwrap();
    fs::write(server_state.join("server-only"),b"server state").unwrap();
    fs::write(client_state.join("client-only"),b"client state").unwrap();
    fs::write(client_root.join("normal"),b"client file").unwrap();
    c.sync_once(true).unwrap();
    assert_eq!(fs::read(root.join("normal")).unwrap(),b"client file");
    assert!(!server_state.join("client-only").exists());
    fs::write(root.join("remote"),b"server file").unwrap();
    server.refresh(true).unwrap();c.sync_once(true).unwrap();
    assert_eq!(fs::read(client_root.join("remote")).unwrap(),b"server file");
    assert!(!client_state.join("server-only").exists());
    assert_eq!(fs::read(server_state.join("server-only")).unwrap(),b"server state");
    assert_eq!(fs::read(client_state.join("client-only")).unwrap(),b"client state");
    drop(c);let _=stop.send(());thread.join().unwrap();
}

#[test]
fn restic_backup_excludes_internal_index_from_local_repository(){
    use cloudsync::restic::{self,Session};
    let t=tempfile::tempdir().unwrap();
    let root=t.path().join("root");
    fs::create_dir(&root).unwrap();
    let state=root.join(WORK).join(INTERNAL_INDEX);
    let config=Config{processor_family:cloudsync::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync::remote_store::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),
        options:BTreeMap::from([("root".into(),t.path().join("repository").to_string_lossy().into_owned())]),
        credentials:BTreeMap::new()};
    let password="internal-index-test-only-password";
    restic::init(&config,password).unwrap();
    {
        let w=Workspace::open(&root,&state).unwrap();
        fs::write(w.state.join("index-only"),b"not a backup file").unwrap();
    }
    fs::write(root.join("normal"),b"real backup").unwrap();
    let first=restic::backup(&root,&state,&config,password,"internal-index").unwrap().unwrap();
    let session=Session::open(&config,password,None).unwrap();
    assert_eq!(session.read_range(&first.id,"workspace/normal",0,11).unwrap(),b"real backup");
    assert!(session.read_range(&first.id,"workspace/.cloudsync-work/index/index-only",0,1).is_err());
    fs::write(state.join("index-only"),b"changed private state").unwrap();
    drop(session);
    assert!(restic::backup(&root,&state,&config,password,"internal-index").unwrap().is_none(),"only internal state changed");
}

