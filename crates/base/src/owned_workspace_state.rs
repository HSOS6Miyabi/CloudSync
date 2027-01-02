//! Exact held workspace state authority shared by driver and application layers.
use anyhow::{ensure,Result};
use rusqlite::Connection;
use std::{fs,path::Path,sync::Arc};
pub type StateProof=Arc<dyn Fn(&Path,&fs::File,bool)->Result<()>+Send+Sync>;
/// The SDK never infers an exemption from a path substring. This adapter
/// supplies the exact, already-registered internal owner and held local-only
/// exclusion witness; standalone/external index opens remain strict.
pub fn owned_state_scope_supplier(dir:&Path)->Result<Option<StateProof>>{
    #[cfg(windows)]{
        let Some(work)=dir.parent() else{return Ok(None)};
        let Some(root)=work.parent() else{return Ok(None)};
        if dir.file_name().and_then(|v|v.to_str())!=Some(crate::model::INTERNAL_INDEX)
            ||work.file_name().and_then(|v|v.to_str())!=Some(crate::model::WORK){return Ok(None)}
        let root=root.canonicalize()?;
        let expected=root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        ensure!(dir.canonicalize()?==expected,"internal state actual path differs");
        if !crate::cloud_native::owned_root(&root)?{return Ok(None)}
        let (state,internal)=crate::model::prepare_state_directory(&root,&expected,false)?;
        ensure!(internal&&state==expected,"internal state owner marker unavailable");
        let w=crate::model::Workspace::open_shared(&root,&state)?;
        let proof:StateProof=Arc::new(move|path,held,directory|{
            w.verify()?;
            let (actual,internal)=crate::model::prepare_state_directory(&w.root,&w.state,false)?;
            ensure!(internal&&actual==w.state&&crate::cloud_native::owned_root(&w.root)?,"state root/marker changed");
            let actual_path=path.canonicalize()?;
            ensure!(if directory{actual_path==w.state}else{actual_path.parent()==Some(w.state.as_path())},
                "foreign state exclusion");
            crate::model::ordinary_handle_identity(held,directory)?;
            crate::managed_local_security::locked_path_matches(held,path)?;
            if crate::cloud_native::is_local_excluded_handle(held){return Ok(())}
            // Native CF may create a regular resident UNPINNED child before
            // its own placeholder exclusion is applied. A positive proof is
            // the already-qualified held immediate parent (or its exact work
            // parent if state directory itself was such a regular child).
            fn ordinary_unpinned(f:&fs::File)->Result<bool>{
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FILE_ATTRIBUTE_TAG_INFO,FileAttributeTagInfo};
                let mut i:FILE_ATTRIBUTE_TAG_INFO=unsafe{std::mem::zeroed()};
                ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileAttributeTagInfo,
                    (&mut i as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)}!=0,
                    "owned inherited state metadata unavailable");
                Ok(i.ReparseTag==0&&i.FileAttributes&0x100000!=0&&i.FileAttributes&(0x400|0x40|0x1000|0x40000|0x400000)==0)
            }
            ensure!(ordinary_unpinned(held)?,"state object not exact local exclusion");
            let parent=if directory{&w.work}else{&w.state};
            let parent_lease=crate::model::ordinary_directory_lease(parent)?;
            crate::managed_local_security::locked_path_matches(&parent_lease,parent)?;
            w.verify()?;
            if crate::cloud_native::is_local_excluded_handle(&parent_lease){return Ok(())}
            ensure!(!directory&&ordinary_unpinned(&parent_lease)?,
                "state parent not positive local exclusion");
            let work_lease=crate::model::ordinary_directory_lease(&w.work)?;
            crate::managed_local_security::locked_path_matches(&work_lease,&w.work)?;
            w.verify()?;
            ensure!(crate::cloud_native::is_local_excluded_handle(&work_lease),
                "state work parent not positive local exclusion");
            Ok(())
        });
        Ok(Some(proof))
    }
    #[cfg(not(windows))]{let _=dir;Ok(None)}
}
pub fn scope<'a>(dir:&'a Path, proof:Option<&'a StateProof>)->Result<Option<cloudsync_workspace_state::LocalExcludedScope<'a>>>{
    proof.map(|p|cloudsync_workspace_state::LocalExcludedScope::new(dir,p.as_ref())).transpose()
}
/// Application-owned state operations share one exact CF/local directory scope.
/// A shared workspace reader cannot authorize migration, creation or recovery.
/// The SDK remains the only low-level authority opener/initializer.
pub fn with_owned_state_scope<T>(
    w:&crate::model::Workspace,
    callback:impl FnOnce(&Path,Option<&cloudsync_workspace_state::LocalExcludedScope<'_>>)->Result<T>,
)->Result<T>{
    w.require_exclusive_owner()?;
    with_observed_state_scope(w,callback)
}
/// The same exact scope for a pure, noncreating read, which a shared workspace
/// reader may do while another process owns the workspace. Never use it to open
/// a writer; open_owned_workspace_state keeps requiring the owner.
pub fn with_observed_state_scope<T>(
    w:&crate::model::Workspace,
    callback:impl FnOnce(&Path,Option<&cloudsync_workspace_state::LocalExcludedScope<'_>>)->Result<T>,
)->Result<T>{
    w.verify()?;
    let proof=owned_state_scope_supplier(&w.state)?;
    let scope=scope(&w.state,proof.as_ref())?;
    let result=callback(&w.state,scope.as_ref())?;
    w.verify()?;
    Ok(result)
}
/// Only a real owner mutation may request creation. False is existing writer
/// access (possibly SQLite recovery), not a read-only inspection. Pure probes
/// use with_owned_state_scope + existing_authority_present_scoped / inspect.
pub fn open_owned_workspace_state(w:&crate::model::Workspace,create:bool)->Result<Option<Connection>>{
    with_owned_state_scope(w,|dir,scope|{
        let exists=cloudsync_workspace_state::existing_authority_present_scoped(dir,scope)?;
        if !exists&&!create{return Ok(None)}
        let c=match (exists,scope){
            (true,Some(s))=>cloudsync_workspace_state::open_existing_scoped(dir,s)?,
            (true,None)=>cloudsync_workspace_state::open_existing(dir)?,
            (false,Some(s))=>cloudsync_workspace_state::open_scoped(dir,s)?,
            (false,None)=>cloudsync_workspace_state::open(dir)?,
        };
        Ok(Some(c))
    })
}
