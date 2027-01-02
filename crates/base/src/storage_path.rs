//! Names below the root of a local storage: checked, and held against a rename.
use anyhow::{ensure,Result};
#[cfg(windows)] use anyhow::Context;
use std::{fs,path::{Path,PathBuf}};
#[cfg(windows)] use std::fs::File;

#[cfg(windows)]
pub fn direct_local_file_id(file:&File)->Result<String>{
    crate::managed_local_security::full_file_identity_handle(file)
}
#[cfg(windows)]
pub fn direct_local_path_lease(root:&Path,p:&str)->Result<Option<(PathBuf,Vec<File>)>>{
    use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT,FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE};
    crate::managed_local_security::ordinary(root,true)?;
    crate::managed_local_security::local_ntfs(root)?;
    let path=local_path(root,p)?;
    ensure!(root.is_absolute()&&path.starts_with(root)&&path!=root,"Direct local removal scope refused");
    let mut chain=path.parent().context("Direct file parent missing")?.ancestors().collect::<Vec<_>>();
    chain.reverse();
    ensure!(chain.len()<=MAX_DELETE_DEPTH+32,"Direct local ancestry exceeds safe limit");
    let mut parents=Vec::with_capacity(chain.len());
    for directory in chain {
        // Attribute-only opens do not enforce delete sharing. List access
        // denies directory renames. Child publication needs write sharing.
        let handle=match fs::OpenOptions::new().read(true).access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT)
            .open(directory){
                Ok(f)=>f,
                Err(e) if e.kind()==std::io::ErrorKind::NotFound&&directory.starts_with(root)&&directory!=root=>return Ok(None),
                Err(e)=>return Err(e.into()),
            };
        let meta=handle.metadata()?;
        ensure!(meta.is_dir()&&meta.file_attributes()&0x400==0,"Direct ancestor not ordinary");
        parents.push(handle);
    }
    // Check the lexical path again under all ancestor leases.
    ensure!(local_path(root,p)?==path,"Direct local path changed");
    Ok(Some((path,parents)))
}
pub fn checked_relative(p:&str)->Result<()>{
    ensure!(!p.is_empty()&&!p.starts_with('/')&&!p.ends_with('/')&&!p.contains(['\\',':','\0'])&&!p.chars().any(char::is_control)&&p.split('/').all(|s|!s.is_empty()&&s!="."&&s!=".."),"invalid storage path");
    Ok(())
}
pub const MAX_DELETE_DEPTH:usize=128;
pub fn local_path(root:&Path,p:&str)->Result<PathBuf>{
    if p.is_empty(){return Ok(root.to_owned())}
    checked_relative(p)?;
    let mut dest=root.to_owned();
    for component in p.split('/'){
        dest.push(component);
        match fs::symlink_metadata(&dest){
            Ok(m)=>{
                ensure!(!m.file_type().is_symlink(),"storage path contains a symbolic link");
                #[cfg(windows)]{
                    use std::os::windows::fs::MetadataExt;
                    ensure!(m.file_attributes()&0x400==0,"storage path contains a reparse point");
                }
            },
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(e)=>return Err(e.into()),
        }
    }
    Ok(dest)
}
