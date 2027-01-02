//! Tests of the lower crates that also need the engine: the client index, the
//! Cloud Files provider and the storage clients.
use crate::{links::*, model::Workspace};
use anyhow::Result;
use std::{collections::BTreeMap, fs};
#[cfg(windows)]
use crate::model::verify_owned_work_ini;
#[cfg(windows)]
use std::{os::windows::fs::MetadataExt, path::PathBuf};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM};

#[test]
fn strma_scan_and_reread_agree_on_suffix() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("ws");
    fs::create_dir(&root)?;
    let target = tmp.path().join("external %20");
    fs::write(&target, b"never read target bytes")?;
    let path = root.join("clip");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &path).map_err(|e| anyhow::anyhow!("creating a symbolic link needs Windows developer mode or an administrator: {e}"))?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &path)?;
    let (name, bytes, entry) = inspect_symlink_as_strm(&path, "clip", &root)?.unwrap();
    assert_eq!(name, "clip.strma");
    assert_eq!(bytes, format!("{}\n", target.display()).as_bytes());
    let (_, again, observed) = read_symlink_strm_for_rel(&root, &name)?.unwrap();
    assert_eq!(again, bytes);
    assert_eq!(entry.hash, observed.hash);
    assert!(read_symlink_strm_for_rel(&root, "clip.strm")?.is_none());
    let ws = Workspace::open(&root, &tmp.path().join("state"))?;
    let mut manifests = Vec::new();
    let scan = ws.scan_content(&Default::default(), true, true, &mut |m| { manifests.push(m); Ok(()) })?;
    assert_eq!(scan[&name].hash, entry.hash);
    assert!(!scan.contains_key("clip"));
    assert_eq!(manifests, [crate::model::manifest(bytes.as_slice())?]);
    assert!(ws.inspect("clip", None, true).is_err());
    let db = crate::index::Index::open(&ws.state.join("index.db"), &ws.root)?;
    crate::clientdb::configure_rules(&db, &Default::default())?;
    crate::clientdb::observe(&ws, &db, crate::observer::Scan::Full(true))?;
    assert_eq!(crate::clientdb::entry(&db.db, 2, &name)?.hash, entry.hash);
    fs::remove_file(&path)?;
    crate::clientdb::observe(&ws, &db, crate::observer::Scan::Paths(BTreeMap::from([("clip".into(), true)])))?;
    assert!(!crate::clientdb::entry(&db.db, 2, &name)?.exists());
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&target, &path)?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &path)?;
    fs::write(root.join(&name), b"literal")?;
    assert!(read_symlink_strm_for_rel(&root, &name)?.is_none());
    assert!(ws.scan(&Default::default(), true).is_err());
    Ok(())
}

#[cfg(windows)]
#[ignore = "needs CLOUDSYNC_CFAPI_TEST=1, CLOUDSYNC_EXPLORER_TEST=1, CLOUDSYNC_INDEX_FOLDER_TEST=1"]
#[test]
fn owned_registered_cfapi_work_name_icon_metadata_survives_local_exclusion(){
    for name in ["CLOUDSYNC_CFAPI_TEST", "CLOUDSYNC_EXPLORER_TEST", "CLOUDSYNC_INDEX_FOLDER_TEST"] {
        assert_eq!(std::env::var(name).as_deref(), Ok("1"), "{name}");
    }
    // Unique actual provider registration, never the user's workspace.
    let mut temp=crate::cloud::sync_root_tempdir("index-folder-owned-").unwrap();
    temp.disable_cleanup(true);let root=temp.path().join("root");let state=temp.path().join("state");
    fs::create_dir(&root).unwrap();let root=root.canonicalize().unwrap();
    struct Cleanup(Option<PathBuf>);
    impl Drop for Cleanup{
        fn drop(&mut self){if let Some(root)=&self.0{let _=crate::cloud::unregister(root);}}
    }
    let mut cleanup=Cleanup(Some(root.clone()));
    let provider=crate::cloud::Provider::start(&root,"http://127.0.0.1:9".into(),"index-folder-owned-fixture".into()).unwrap();
    assert!(crate::cloud::owned_root(&root).unwrap()&&crate::cloud::explorer_registered(&root).unwrap());
    let w=Workspace::open(&root,&state).unwrap();
    let work=w.work.clone();let p=work.join("desktop.ini");
    let flags=FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM;
    assert_eq!(fs::symlink_metadata(&work).unwrap().file_attributes()&flags,flags);
    assert!(verify_owned_work_ini(&work).unwrap());let bytes=fs::read(&p).unwrap();
    let _=crate::cloud::exclude_internal_work_dir(&root);
    assert!(crate::cloud::is_local_excluded_path(&work),"actual CFAPI work exclusion missing");
    assert_eq!(fs::symlink_metadata(&work).unwrap().file_attributes()&flags,flags);
    assert!(verify_owned_work_ini(&work).unwrap());
    assert_eq!(fs::read(&p).unwrap(),bytes);
    drop(w);
    let w=Workspace::open(&root,&state).unwrap();
    assert!(crate::cloud::is_local_excluded_path(&w.work));
    assert_eq!(fs::symlink_metadata(&w.work).unwrap().file_attributes()&flags,flags);
    assert!(verify_owned_work_ini(&w.work).unwrap());
    assert_eq!(fs::read(&p).unwrap(),bytes);
    println!("actual owned CFAPI excluded work H/S+managed desktop.ini survived owner reopen");
    drop(w);drop(provider);crate::cloud::unregister(&root).unwrap();
    assert!(!crate::cloud::owned_root(&root).unwrap()&&!crate::cloud::explorer_registered(&root).unwrap());
    cleanup.0=None;temp.disable_cleanup(false);
}

#[test]
fn onedrive_generic_destination_requires_drive_and_ignores_credential_rotation() {
    use crate::remote_store::{Config, OpenDirectStore, OpenStore};
    let mut config = Config {
        processor_family:crate::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "onedrive".into(),
        options: Default::default(),
        credentials: [("access_token".into(), "OLD".into())].into(),
    };
    assert!(config.destination_fingerprint().is_err());
    assert!(config.open().is_err());
    config.options.insert("drive_id".into(), "first".into());
    let original = config.destination_fingerprint().unwrap();
    config
        .credentials
        .insert("access_token".into(), "NEW".into());
    assert_eq!(original, config.destination_fingerprint().unwrap());
    config.options.insert("drive_id".into(), "second".into());
    assert_ne!(original, config.destination_fingerprint().unwrap());
    config.options.insert("drive_id".into(), "first".into());
    config.options.insert("root".into(), "documents".into());
    assert_ne!(original, config.destination_fingerprint().unwrap());
    assert!(config
        .open_direct()
        .err()
        .unwrap()
        .to_string()
        .contains("native onedrive"));
}
