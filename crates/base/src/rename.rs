//! Atomic rename that never replaces an existing destination.
use crate::model::sync_dir;
use anyhow::{Context,Result};
use std::path::Path;
pub fn rename_no_replace(from:&Path,to:&Path)->Result<()>{
    #[cfg(target_os="linux")]{
        use std::os::unix::ffi::OsStrExt;
        let a=std::ffi::CString::new(from.as_os_str().as_bytes())?;let b=std::ffi::CString::new(to.as_os_str().as_bytes())?;
        let r=unsafe{libc::syscall(libc::SYS_renameat2,libc::AT_FDCWD,a.as_ptr(),libc::AT_FDCWD,b.as_ptr(),libc::RENAME_NOREPLACE)};
        if r!=0{return Err(std::io::Error::last_os_error().into());}
    }
    #[cfg(target_os="macos")]{
        use std::os::unix::ffi::OsStrExt;
        extern "C"{fn renamex_np(a:*const libc::c_char,b:*const libc::c_char,flags:libc::c_uint)->libc::c_int;}
        let a=std::ffi::CString::new(from.as_os_str().as_bytes())?;let b=std::ffi::CString::new(to.as_os_str().as_bytes())?;
        if unsafe{renamex_np(a.as_ptr(),b.as_ptr(),0x00000004)}!=0{return Err(std::io::Error::last_os_error().into());}
    }
    #[cfg(windows)]{
        use std::os::windows::ffi::OsStrExt;
        let a:Vec<_>=from.as_os_str().encode_wide().chain(Some(0)).collect();let b:Vec<_>=to.as_os_str().encode_wide().chain(Some(0)).collect();
        if unsafe{windows_sys::Win32::Storage::FileSystem::MoveFileExW(a.as_ptr(),b.as_ptr(),0)}==0{return Err(std::io::Error::last_os_error().into());}
    }
    #[cfg(not(any(target_os="linux",target_os="macos",windows)))]
    anyhow::bail!("atomic no-replacement rename is unavailable");
    sync_dir(from.parent().context("missing move source parent")?)?;
    sync_dir(to.parent().context("missing move destination parent")?)?;
    Ok(())
}

/// Native descriptor-relative no-clobber move. This is only a syscall
/// primitive: the owner must qualify both directory handles and exact source
/// leaf, reserve intent first, independently read back the result and sync
/// both held directories. No path reopen, copy, hardlink or fallback.
#[cfg(unix)]
#[doc(hidden)]
pub fn rename_no_replace_at(from_dir:std::os::fd::RawFd,from:&std::ffi::CStr,
    to_dir:std::os::fd::RawFd,to:&std::ffi::CStr)->std::io::Result<()>{
    use std::io::{Error,ErrorKind};
    let leaf=|v:&std::ffi::CStr|{let b=v.to_bytes();!b.is_empty()&&b!=b"."&&b!=b".."&&!b.contains(&b'/')};
    if from_dir<0||to_dir<0||!leaf(from)||!leaf(to){return Err(ErrorKind::InvalidInput.into())}
    #[cfg(target_os="linux")]
    let result=unsafe{libc::syscall(libc::SYS_renameat2,from_dir,from.as_ptr(),to_dir,to.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(target_os="macos")]
    let result=unsafe{libc::renameatx_np(from_dir,from.as_ptr(),to_dir,to.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(not(any(target_os="linux",target_os="macos")))]
    {let _=(from_dir,to_dir,from,to);return Err(ErrorKind::Unsupported.into());}
    #[cfg(any(target_os="linux",target_os="macos"))]
    if result==0{Ok(())}else{Err(Error::last_os_error())}
}

#[cfg(all(test,any(target_os="linux",target_os="macos")))]
#[test]
fn held_parent_noreplace_moves_exact_inode_and_refuses_foreign_destination()->Result<()>{
    use std::{fs::{self,File},ffi::CString,os::{fd::AsRawFd,unix::fs::MetadataExt}};
    let t=tempfile::tempdir()?;
    let a=t.path().join("a");let b=t.path().join("b");
    fs::create_dir(&a)?;fs::create_dir(&b)?;
    let ad=File::open(&a)?;let bd=File::open(&b)?;
    fs::write(a.join("source"),b"owned")?;fs::write(b.join("target"),b"foreign")?;
    let source=File::open(a.join("source"))?;
    let from=CString::new("source")?;let to=CString::new("target")?;
    assert!(rename_no_replace_at(ad.as_raw_fd(),&from,bd.as_raw_fd(),&to).is_err());
    assert_eq!(fs::read(b.join("target"))?,b"foreign");
    assert_eq!(fs::metadata(a.join("source"))?.ino(),source.metadata()?.ino());
    fs::remove_file(b.join("target"))?;
    rename_no_replace_at(ad.as_raw_fd(),&from,bd.as_raw_fd(),&to)?;
    ad.sync_all()?;bd.sync_all()?;
    let actual=fs::metadata(b.join("target"))?;
    assert_eq!((actual.dev(),actual.ino(),actual.nlink()),(source.metadata()?.dev(),source.metadata()?.ino(),1));
    assert_eq!(fs::read(b.join("target"))?,b"owned");
    assert!(!a.join("source").exists());
    assert!(rename_no_replace_at(ad.as_raw_fd(),&CString::new("../a")?,bd.as_raw_fd(),&to).is_err());
    Ok(())
}
