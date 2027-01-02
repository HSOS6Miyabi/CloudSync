//! Which paths the WPS index may be read from, and the check of one local name
//! against the replacements that this index still holds.
#[cfg(windows)] use crate::cloud;
use cloudsync_base::model::{self,Workspace};
use anyhow::{ensure,Result};
use rusqlite::Connection;
use std::{fs,path::Path};

// Seed-only ordinary source identity. The held read handle denies write/delete
// sharing and is retained with its selected-directory lease through RESULT.
/// Only generated exact transaction-shaped leaves touch the shared journal.
/// Existing WPS reserved names are not proof of ownership; foreign/unbound
/// remain untouched and are never recognized as native owned candidates.
#[cfg(windows)]
#[doc(hidden)] pub fn audit_native_replacement_scan_leaf(w:&Workspace,name:&str,scope:Option<&str>)->Result<()>{
    use cloudsync_base::native_replacement::{self,NativeCandidateProvenance};
    let path=w.root.join(name.replace('/',std::path::MAIN_SEPARATOR_STR));
    if !native_replacement::is_target_parent_candidate_name(&path){return Ok(())}
    w.verify()?;
    let stored_scope;
    let scope=if let Some(scope)=scope{scope}else{
        let db_path=w.state.join("wps-sync.db");
        verify_index_path(&db_path,&w.state)?;
        let db=Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        stored_scope=db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get::<_,String>(0))?;
        &stored_scope
    };
    match native_replacement::inspect_existing_target_parent_candidate(w,scope,&path)?{
        NativeCandidateProvenance::OwnedActive=>Ok(()),
        NativeCandidateProvenance::NotTransactionName=>Ok(()),
        NativeCandidateProvenance::UnqualifiedRetain=>{
            // No own/hidden attribution or CF mutation. Existing reserved
            // namespace policy still retains this object untouched.
            // A journal provenance HOLD is not a detected foreign hard link.
            cloudsync_base::sync_protocol::emit_sync_deferred(&[]);Ok(())
        }
    }
}
#[doc(hidden)] pub fn verify_index_path(path:&Path,state:&Path)->Result<()> {
    // Two reparse points are expected: the exact registered root above the
    // recommended index, and CloudSync's own local-only mark below it.
    let root=state.parent().and_then(Path::parent)
        .filter(|root|root.join(model::WORK).join(model::INTERNAL_INDEX)==state);
    verify_wps_path(path,false,root)
}
#[doc(hidden)] pub fn verify_wps_path(path:&Path,allow_cloud:bool,_registered_root:Option<&Path>)->Result<()> {
    ensure!(path.is_absolute(), "Choose an absolute local file path");
    for item in path.ancestors().filter(|p| p.file_name().is_some()) {
        let metadata=fs::symlink_metadata(item)?;
        ensure!(!metadata.file_type().is_symlink(), "Symbolic links are not supported for file history");
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const REPARSE_POINT:u32=0x400;
            ensure!(
                metadata.file_attributes() & REPARSE_POINT == 0
                    || (allow_cloud && cloud::is_placeholder(item))
                    // Never a link or a remote file: exactly the local-only mark.
                    || (_registered_root.is_some_and(|root|item.starts_with(root.join(model::WORK)))
                        && cloud::is_local_excluded_path(item))
                    || (metadata.is_dir() && _registered_root.is_some_and(|root|
                        cloudsync_base::workspace_paths::strip_verbatim_prefix(item)==cloudsync_base::workspace_paths::strip_verbatim_prefix(root))
                        && Some(item.canonicalize()?.as_path())==_registered_root && cloud::owned_root(item)?),
                "Unrecognized reparse point in file history path"
            );
        }
        #[cfg(not(windows))]
        let _=allow_cloud;
    }
    Ok(())
}
