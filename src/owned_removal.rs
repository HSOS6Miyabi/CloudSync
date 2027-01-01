//! Removes a file CloudSync owns without ever deleting another one.
//!
//! POSIX can only remove a name, so the name is first moved aside without
//! replacing anything, compared with the file that was checked, and only then
//! removed. A file that took the name in between is moved back.
use std::{ffi::{CString,OsString},fs::{self,File,Metadata},io::{Error,ErrorKind},mem::MaybeUninit,os::{fd::{AsRawFd,FromRawFd,RawFd},unix::{ffi::{OsStrExt,OsStringExt},fs::{MetadataExt,OpenOptionsExt}}},path::{Path,PathBuf}};
use anyhow::{bail,ensure,Context,Result};

/// Fixed per file, so the next call finds and finishes an interrupted removal.
fn parked(path:&Path)->Result<PathBuf>{
    let mut name=path.file_name().context("owned file name")?.as_bytes().to_vec();
    name.extend_from_slice(b".removing");
    Ok(path.with_file_name(OsString::from_vec(name)))
}
pub(crate) fn interrupted(path:&Path)->bool{
    parked(path).is_ok_and(|p|!fs::symlink_metadata(p).is_err_and(|e|e.kind()==ErrorKind::NotFound))
}
fn name(path:&Path)->Result<CString>{Ok(CString::new(path.file_name().context("owned file name")?.as_bytes())?)}
fn open_at(dir:RawFd,name:&CString)->Result<Option<File>>{
    let fd=unsafe{libc::openat(dir,name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd>=0{return Ok(Some(unsafe{File::from_raw_fd(fd)}))}
    match Error::last_os_error(){e if e.kind()==ErrorKind::NotFound=>Ok(None),e=>Err(e.into())}
}
fn move_no_replace(dir:RawFd,from:&CString,to:&CString)->std::io::Result<()>{
    #[cfg(target_os="linux")]
    let result=unsafe{libc::syscall(libc::SYS_renameat2,dir,from.as_ptr(),dir,to.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(target_os="macos")]
    let result=unsafe{libc::renameatx_np(dir,from.as_ptr(),dir,to.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(not(any(target_os="linux",target_os="macos")))]
    let result={let _=(dir,from,to);return Err(ErrorKind::Unsupported.into())};
    #[cfg(any(target_os="linux",target_os="macos"))]
    if result==0{Ok(())}else{Err(Error::last_os_error())}
}
fn names(dir:RawFd,name:&CString,held:&Metadata)->bool{
    let mut now=MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(dir,name.as_ptr(),now.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return false}
    let now=unsafe{now.assume_init()};
    (now.st_dev as u64,now.st_ino as u64,now.st_uid,now.st_nlink as u64)==(held.dev(),held.ino(),held.uid(),1)
}
fn unlink(dir:&File,name:&CString)->Result<()>{
    if unsafe{libc::unlinkat(dir.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(Error::last_os_error().into())}
    dir.sync_all()?;Ok(())
}
/// The folder must belong to this user and be writable by nobody else: then no
/// other user can touch the parked name between its check and its removal.
/// `verify` decides whether the open file is the one to remove.
pub(crate) fn remove_verified(path:&Path,verify:impl FnMut(&mut File)->Result<()>)->Result<()>{
    remove_steps(path,verify,|_|Ok(()))
}
#[derive(Debug,PartialEq,Clone,Copy)]
enum Step{Checked,Parked}
fn remove_steps(path:&Path,mut verify:impl FnMut(&mut File)->Result<()>,mut at:impl FnMut(Step)->Result<()>)->Result<()>{
    let dir=fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW).open(path.parent().context("owned file folder")?)?;
    let md=dir.metadata()?;
    ensure!(md.uid()==unsafe{libc::geteuid()}&&md.mode()&0o022==0,"{} is writable by others, so {} is not removed; \
        a file system without Unix permissions, such as a Windows drive under WSL, always looks like this",
        path.parent().unwrap_or(path).display(),path.display());
    let fd=dir.as_raw_fd();let (from,aside)=(name(path)?,name(&parked(path)?)?);
    let mut check=|mut file:File|->Result<Metadata>{
        let held=file.metadata()?;
        ensure!(held.is_file()&&held.nlink()==1,"owned file is not ordinary; retained");
        verify(&mut file)?;Ok(held)
    };
    if let Some(file)=open_at(fd,&aside)?{
        let held=check(file).context("file of an interrupted removal differs; retained")?;
        ensure!(names(fd,&aside,&held),"file of an interrupted removal changed; retained");
        unlink(&dir,&aside)?;
    }
    let Some(file)=open_at(fd,&from)? else{return Ok(())};
    let held=check(file)?;at(Step::Checked)?;
    move_no_replace(fd,&from,&aside).with_context(||format!("{} is not removed; \
        its file system may not be able to rename without replacing another file",path.display()))?;
    dir.sync_all()?;
    if !names(fd,&aside,&held){
        // Another file took the name. Keep both when the old name is taken again.
        let back=move_no_replace(fd,&aside,&from);dir.sync_all()?;
        back.context("another file replaced an owned file; both retained")?;
        bail!("another file replaced an owned file; retained");
    }
    at(Step::Parked)?;
    unlink(&dir,&aside)
}

/// What the removal needs from the file system, for tests in the temporary folder.
#[cfg(test)]
pub(crate) fn require_capable(dir:&Path){
    let (from,to)=(dir.join("probe"),dir.join("probe.moved"));fs::write(&from,b"").unwrap();
    let held=File::open(dir).unwrap();let renamed=move_no_replace(held.as_raw_fd(),&name(&from).unwrap(),&name(&to).unwrap());
    let _=fs::remove_file(&from);let _=fs::remove_file(&to);
    fs::set_permissions(dir,std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    assert!(renamed.is_ok()&&fs::metadata(dir).unwrap().mode()&0o022==0,
        "this test needs TMPDIR on a file system with Unix permissions and a rename that replaces nothing, not on a Windows drive under WSL: {}",dir.display());
}
#[cfg(test)]
mod tests{
    use super::*;
    use std::{io::Read,os::unix::fs::PermissionsExt};
    fn body(expected:&'static [u8])->impl FnMut(&mut File)->Result<()>{
        move|file|{let mut b=Vec::new();file.read_to_end(&mut b)?;ensure!(b==expected,"other content");Ok(())}
    }
    fn listing(dir:&Path)->Vec<(String,Vec<u8>)>{
        let mut rows:Vec<_>=fs::read_dir(dir).unwrap().map(|e|{let e=e.unwrap();(e.file_name().into_string().unwrap(),fs::read(e.path()).unwrap())}).collect();
        rows.sort();rows
    }
    fn folder()->tempfile::TempDir{let t=tempfile::tempdir().unwrap();fs::set_permissions(t.path(),fs::Permissions::from_mode(0o755)).unwrap();t}
    #[test]
    fn a_file_swapped_in_after_the_check_is_moved_back(){
        let t=folder();let p=t.path().join("owned");let aside=t.path().join("moved-away");
        fs::write(&p,b"mine").unwrap();
        assert!(remove_steps(&p,body(b"mine"),|s|{if s==Step::Checked{fs::rename(&p,&aside)?;fs::write(&p,b"foreign")?;}Ok(())}).is_err());
        assert_eq!(listing(t.path()),[("moved-away".into(),b"mine".to_vec()),("owned".into(),b"foreign".to_vec())]);
        // The same for a symbolic link and for a second name of the owned file.
        fs::remove_file(&p).unwrap();fs::rename(&aside,&p).unwrap();
        assert!(remove_steps(&p,body(b"mine"),|s|{if s==Step::Checked{fs::rename(&p,&aside)?;std::os::unix::fs::symlink(&aside,&p)?;}Ok(())}).is_err());
        assert!(fs::symlink_metadata(&p).unwrap().is_symlink()&&!interrupted(&p));
        fs::remove_file(&p).unwrap();fs::rename(&aside,&p).unwrap();
        assert!(remove_steps(&p,body(b"mine"),|s|{if s==Step::Checked{fs::hard_link(&p,&aside)?;}Ok(())}).is_err());
        assert_eq!(listing(t.path()),[("moved-away".into(),b"mine".to_vec()),("owned".into(),b"mine".to_vec())]);
    }
    #[test]
    fn a_removal_stopped_halfway_is_finished_by_the_next_call(){
        let t=folder();let p=t.path().join("owned");fs::write(&p,b"mine").unwrap();
        assert!(remove_steps(&p,body(b"mine"),|s|{ensure!(s!=Step::Parked,"crash");Ok(())}).is_err());
        assert!(!p.exists()&&interrupted(&p));
        // A file that only has the parked name by chance is never removed.
        assert!(remove_verified(&p,body(b"other")).is_err());assert!(interrupted(&p));
        remove_verified(&p,body(b"mine")).unwrap();
        assert!(listing(t.path()).is_empty());
        remove_verified(&p,body(b"mine")).unwrap();
    }
    #[test]
    fn a_folder_others_can_write_to_is_refused_unchanged(){
        let t=folder();let p=t.path().join("owned");fs::write(&p,b"mine").unwrap();
        for mode in [0o775,0o757,0o1777]{
            fs::set_permissions(t.path(),fs::Permissions::from_mode(mode)).unwrap();
            assert!(remove_verified(&p,body(b"mine")).is_err(),"{mode:o}");
            assert_eq!(listing(t.path()),[("owned".into(),b"mine".to_vec())]);
        }
    }
}
