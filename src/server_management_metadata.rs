//! Explicit native Server owner metadata observation. Never an HTTP endpoint,
//! renderer, content proof, or authority to replace an object.
use super::Server;
use anyhow::{ensure,Context,Result};
use cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectObservation;

impl Server{
    pub(crate) fn observe_management_existing_object(&self,relative:&str)->Result<UnqualifiedStoredObjectObservation>{
        ensure!(!self.shared_workspace&&crate::model::valid_path(relative)&&!crate::model::has_reserved_dot_segment(relative),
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
        let actual=crate::remote_history_transport::local::observe_local_management_existing_object(&self.w.root,relative,Some(&before))?;
        ensure!(current()?==before,"native Server indexed observation changed");
        owner.verify_native_server_workspace(&self.w)?;
        Ok(actual.into())
    }
}
