//! Explicit native Server owner metadata observation. Never an HTTP endpoint,
//! renderer, content proof, or authority to replace an object.
use super::Server;
use anyhow::{ensure,Context,Result};
use cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectObservation;

impl Server{
    pub(crate) fn observe_management_existing_object(&self,relative:&str)->Result<UnqualifiedStoredObjectObservation>{
        ensure!(!self.shared_workspace&&cloudsync_base::model::valid_path(relative)&&!cloudsync_base::model::has_reserved_dot_segment(relative),
            "native Server management observation requires an ordinary live path and exclusive registered owner");
        let owner=self.management_family.as_deref().context("native Server registered family owner unavailable")?;
        owner.verify_native_server_workspace(&self.w)?;
        let current=||self.read_index(|db|{
            ensure!(db.pending()?.is_none(),"native Server index mutation pending");
            let entry=db.entry(relative)?;
            ensure!(entry.kind=="file"&&entry.valid()&&!entry.object_id.is_empty()&&entry.revision>0&&!entry.file_key.is_empty(),
                "native Server ordinary committed index metadata unavailable");
            Ok(entry)
        });
        let before=current()?;
        // Existing shared native adapter observes full root/parent/file ID,
        // positive actual file generation, exact extent, and the existing
        // index's metadata constraints. It does not read logical bytes, and
        // catalog object_id/revision/hash are not substituted for native IDs.
        let actual=cloudsync_engine::remote_history_transport::local::observe_local_management_existing_object(&self.w.root,relative,Some(&before))?;
        ensure!(current()?==before,"native Server indexed observation changed");
        owner.verify_native_server_workspace(&self.w)?;
        Ok(actual.into())
    }
}

#[cfg(test)]
#[test]
fn registered_native_server_metadata_uses_actual_root_parent_and_file_generation()->Result<()> {
    use std::{fs,os::windows::fs::OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
    use cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute;
    let t=tempfile::tempdir()?;
    let root=t.path().join("root");let state=t.path().join("state");fs::create_dir(&root)?;
    fs::create_dir(root.join("sub"))?;let path=root.join("sub/item.txt");fs::write(&path,b"own body")?;
    let registry=cloudsync_engine::workspaces::Registry::owned_fixture(&t)?;
    let route=RegisteredWorkspaceRoute::preflight_native_server_in(registry,"native-metadata",&root,&state,true)?;
    let server=Server::open_registered(route,"synthetic-native-owner-token".into(),crate::storage::Policy::default())?;
    // A live compatible writer handle does not block this read-only native
    // metadata observation. No source bytes are streamed into any file.
    let writer=fs::OpenOptions::new().write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).open(&path)?;
    let UnqualifiedStoredObjectObservation::Hierarchy(first)=server.observe_management_existing_object("sub/item.txt")? else{panic!("native metadata became key-addressed")};
    let actual=fs::File::open(&path)?;
    assert_eq!(first.root_id,cloudsync_base::model::ordinary_directory_full_identity(&server.w.root)?);
    assert_eq!(first.parent_id,cloudsync_base::model::ordinary_directory_full_identity(&server.w.root.join("sub"))?);
    assert_eq!(first.object_id,cloudsync_base::managed_local_security::full_file_identity_handle(&actual)?);
    assert_eq!(first.version,cloudsync_transfer_io::source::ordinary_generation_handle(&actual)?);
    assert_eq!(first.stored_bytes,8);assert!(first.condition.is_none());drop((actual,writer));
    assert!(server.observe_management_existing_object("../outside").is_err());
    assert!(server.observe_management_existing_object("sub/absent.txt").is_err());
    let old_time=fs::metadata(&path)?.modified()?;
    let preserved=t.path().join("preserved-original");fs::rename(&path,&preserved)?;
    fs::write(&path,b"own body")?;
    fs::File::options().write(true).open(&path)?.set_modified(old_time)?;
    assert!(server.observe_management_existing_object("sub/item.txt").is_err(),"same-content different native identity was accepted as recorded server member");
    assert_eq!(fs::read(&path)?,b"own body");assert_eq!(fs::read(&preserved)?,b"own body");
    let store=cloudsync_store::remote_store::Store::Local(server.w.root.clone());
    let Some(UnqualifiedStoredObjectObservation::Hierarchy(replacement))=cloudsync_engine::remote_history_transport::observe_management_existing_object(&store,"sub/item.txt")? else{panic!("native Store metadata unavailable")};
    assert_ne!(replacement.object_id,first.object_id);
    // Standalone ordinary Server (no actual family registration token) is not
    // upgraded to a management owner merely by exposing a local directory.
    let other=t.path().join("other");let other_state=t.path().join("other-state");fs::create_dir(&other)?;fs::write(other.join("file"),b"data")?;
    let unregistered=Server::open(&other,&other_state,"synthetic-native-owner-token".into())?;
    assert!(unregistered.observe_management_existing_object("file").is_err());Ok(())
}
