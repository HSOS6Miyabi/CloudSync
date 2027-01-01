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
