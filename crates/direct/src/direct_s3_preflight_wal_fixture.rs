// Included only by DirectIndexPreflight's Windows test module. The child
// commits an uncertainty attempt into a genuinely uncheckpointed owned WAL
// and exits naturally; the parent checks the actual private recovered view.
#[test]
#[ignore = "explicit owned startup S3 WAL and marker-only fixture"]
fn owned_s3_publication_wal_and_marker_only_startup_hold()->Result<()> {
    use crate::{direct::Direct,remote_store::Config};
    use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
    ensure!(std::env::var("CLOUDSYNC_DIRECT_S3_WAL_FIXTURE").as_deref()==Ok("owned-s3-wal-fence-v1"),"explicit owned fixture approval required");
    ensure!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref()==Ok("off"),"owned USN policy required");
    if let Some(path)=std::env::var_os("CLOUDSYNC_DIRECT_S3_WAL_CHILD"){
        let state=PathBuf::from(path).canonicalize()?;let parent=state.parent().context("fixture parent")?;
        ensure!(state.file_name().and_then(|s|s.to_str())==Some("state")&&parent.parent()==Some(std::env::temp_dir().canonicalize()?.as_path())&&
            parent.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("cloudsync-direct-wal-fixture-")),"unqualified fixture path");
        ordinary(parent,&fs::symlink_metadata(parent)?,true)?;
        let nonce=std::env::var("CLOUDSYNC_DIRECT_S3_WAL_NONCE")?;
        ensure!(nonce.len()==32&&nonce.bytes().all(|b|b.is_ascii_hexdigit()),"invalid fixture scope nonce");
        let witness=parent.join("owned-s3-wal-child.scope");ordinary(&witness,&fs::symlink_metadata(&witness)?,false)?;
        ensure!(fs::read(&witness)?==nonce.as_bytes(),"fixture child scope witness mismatch");
        ordinary(&state,&fs::symlink_metadata(&state)?,true)?;
        let db_path=state.join(DB);ordinary(&db_path,&fs::symlink_metadata(&db_path)?,false)?;
        ensure!(sidecars(&state)?.is_empty(),"fixture DB not initially clean");
        let db=Connection::open_with_flags(state.join(DB),OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        cloudsync_engine::clientdb::register(&db)?;cloudsync_engine::range_tree::register(&db)?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA wal_autocheckpoint=0;")?;
        let epoch=query_meta(&db,"epoch")?.context("fixture epoch")?;
        ensure!(query_meta(&db,"direct_destination")?.as_deref()==Some("owned-s3-wal-destination")&&query_meta(&db,"direct_storage")?.as_deref()==Some("owned-s3-wal-storage"),"unexpected fixture binding");
        let owner=serde_json::to_vec(&serde_json::json!({"version":1,"workspace":epoch}))?;
        let desired=model::Entry{kind:"file".into(),hash:model::digest(b"owned WAL source"),size:b"owned WAL source".len() as u64,..Default::default()};
        let _attempt=super::super::direct_s3_publication::begin(&db,"owned.bin","files/owned.bin",&model::Entry::default(),&desired,&owner)?;
        ensure!(super::super::direct_s3_publication::gate(&db).err().is_some_and(|e|e.downcast_ref::<super::super::direct_s3_publication::Hold>().is_some())&&state.join(WAL).metadata()?.len()>32,"fixture unknown attempt not committed in WAL");
        // Natural process exit closes OS handles, not a SQLite clean checkpoint.
        std::mem::forget(db);
        println!("OWNED_S3_WAL_CHILD_COMMITTED");return Ok(())
    }
    crate::remote_store::initialize_tls();
    let calls=Arc::new(AtomicUsize::new(0));
    let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let (endpoint,stop,task)=runtime.block_on(async{
        let listener=tokio::net::TcpListener::bind(("127.0.0.1",0)).await?;
        let endpoint=format!("http://{}",listener.local_addr()?);
        let router=axum::Router::new().fallback({
            let calls=calls.clone();
            move ||{let calls=calls.clone();async move{
                calls.fetch_add(1,Ordering::SeqCst);
                axum::http::StatusCode::BAD_REQUEST
            }}
        });
        let (stop,done)=tokio::sync::oneshot::channel::<()>();
        let task=tokio::spawn(async move{axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await});
        Ok::<_,anyhow::Error>((endpoint,stop,task))
    })?;
    let outcome:Result<()>= (||{
        let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"s3".into(),options:std::collections::BTreeMap::from([
            ("endpoint".into(),endpoint),("bucket".into(),"fixture".into()),("region".into(),"us-east-1".into()),
            ("access_key_id".into(),"local-fixture".into()),("secret_access_key".into(),"local-fixture-key".into()),
            ("disable_config_load".into(),"true".into()),("disable_ec2_metadata".into(),"true".into()),
            ("enable_virtual_host_style".into(),"false".into())]),credentials:Default::default()};
        for wal in [false,true]{
            let (_t,root,state)=fixture();
            let index=cloudsync_engine::index::Index::open(&state.join(DB),&root)?;
            index.db.execute("INSERT INTO meta VALUES('direct_destination','owned-s3-wal-destination'),('direct_storage','owned-s3-wal-storage')",[])?;
            if wal{
                index.db.execute_batch("CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;
                    CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY);
                    CREATE TABLE direct_delete_identity(path TEXT PRIMARY KEY,physical TEXT NOT NULL) WITHOUT ROWID;
                    INSERT INTO client_pending VALUES('owned.bin');")?;
            }else{
                // A marker without a usable table is independently sufficient
                // for fail-closed startup, never a recovery or clearance path.
                index.db.execute("INSERT INTO meta VALUES('direct_s3_publication_required_v1','owned-marker-only')",[])?;
            }
            drop(index);
            ensure!(sidecars(&state)?.is_empty(),"fixture index did not close cleanly");
            if wal{
                let checkpointed=fs::read(state.join(DB))?;
                let nonce=model::new_id();let witness=state.parent().context("fixture scope")?.join("owned-s3-wal-child.scope");
                let mut f=OpenOptions::new().write(true).create_new(true).open(&witness)?;std::io::Write::write_all(&mut f,nonce.as_bytes())?;f.sync_all()?;drop(f);
                let mut child=std::process::Command::new(std::env::current_exe()?);
                child.args(["--ignored","--exact","direct::direct_index_preflight::tests::owned_s3_publication_wal_and_marker_only_startup_hold","--nocapture","--test-threads=1"]).env_clear();
                for k in ["SystemRoot","WINDIR","COMSPEC","PATHEXT","TEMP","TMP","USERPROFILE","APPDATA","LOCALAPPDATA"]{
                    if let Some(v)=std::env::var_os(k){child.env(k,v);}
                }
                child.env("CLOUDSYNC_DIRECT_S3_WAL_FIXTURE","owned-s3-wal-fence-v1").env("CLOUDSYNC_DIRECT_S3_WAL_CHILD",&state).env("CLOUDSYNC_DIRECT_S3_WAL_NONCE",&nonce).env("CLOUDSYNC_USN_ACCESS","off");
                let output=child.output()?;
                ensure!(output.status.success()&&String::from_utf8_lossy(&output.stdout).matches("OWNED_S3_WAL_CHILD_COMMITTED").count()==1,"owned WAL child did not finish");
                ensure!(state.join(WAL).metadata()?.len()>32&&fs::read(state.join(DB))?==checkpointed,"fixture WAL was not uncheckpointed");
            }
            let before=inventory(&state);
            let error=Direct::open(&root,&state,&cfg,false,false,false).err().context("held S3 index opened")?;
            ensure!(error.downcast_ref::<super::super::direct_s3_publication::Hold>().is_some(),"startup did not report typed S3 uncertainty hold");
            ensure!(inventory(&state)==before&&!root.join(model::WORK).exists()&&calls.load(Ordering::SeqCst)==0,"held startup changed origin or contacted provider");
        }
        println!("DIRECT_S3_WAL_PREFLIGHT_PASS marker_only=1 committed_uncheckpointed_wal=1 original_bytes_unchanged=2 startup_provider_calls=0");
        Ok(())
    })();
    let _=stop.send(());runtime.block_on(task)??;outcome
}