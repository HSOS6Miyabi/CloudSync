
 //! Windows initial managed-local capability and private storage root.
 //! No privilege elevation, ACL changes to existing directories, or remote FS.
 use anyhow::{ensure,Context,Result};
 use std::{fs::{self,File},path::{Path,PathBuf}};
 // The return phase is not proof that a destination was left unchanged;
 // after any uncertain syscall outcome the journal must recheck identity.
 #[derive(Clone,Copy,Debug,PartialEq,Eq)]
 pub enum LockedRenameIssue{BeforeCall,SystemCallRejected,PostconditionUnconfirmed}
 impl std::fmt::Display for LockedRenameIssue{
  fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(match self{
   Self::BeforeCall=>"rename preparation failed before system call",
   Self::SystemCallRejected=>"rename system call returned failure; location must be verified",
   Self::PostconditionUnconfirmed=>"rename system call returned success; target identity not confirmed",
  })}
 }
 impl std::error::Error for LockedRenameIssue{}
 #[cfg(windows)] mod platform{
  use super::*;
  use std::{ffi::c_void,os::windows::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle},ptr::null_mut};
  use windows_sys::Win32::{
   Foundation::{CloseHandle,LocalFree,HANDLE},
   Security::{GetTokenInformation,TokenUser,TOKEN_USER,TOKEN_QUERY,PSID,IsValidSid,GetLengthSid,EqualSid,IsWellKnownSid,WinLocalSystemSid,WinBuiltinAdministratorsSid,GetAce,GetSecurityDescriptorControl,ACL,ACE_HEADER,ACCESS_ALLOWED_ACE,SECURITY_ATTRIBUTES,OWNER_SECURITY_INFORMATION,DACL_SECURITY_INFORMATION,SE_DACL_PROTECTED},
   Security::Authorization::{ConvertSidToStringSidW,ConvertStringSecurityDescriptorToSecurityDescriptorW,GetSecurityInfo,SDDL_REVISION_1,SE_FILE_OBJECT},
   Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION,FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_OPEN_REPARSE_POINT,CreateDirectoryW,READ_CONTROL,FILE_READ_ATTRIBUTES},
   System::{Threading::{GetCurrentProcess,OpenProcessToken},SystemServices::{ACCESS_ALLOWED_ACE_TYPE,FILE_PERSISTENT_ACLS,FILE_SUPPORTS_HARD_LINKS}},
  };
  fn wide(p:&Path)->Vec<u16>{p.as_os_str().encode_wide().chain(Some(0)).collect()}
  struct Handle(HANDLE);impl Drop for Handle{fn drop(&mut self){unsafe{CloseHandle(self.0)};}}
  struct Local(*mut c_void);impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0)};}}}
  struct UserSid{_data:Vec<usize>,sid:PSID}
  /// Everything CloudSync creates belongs to the current user. An elevated
  /// process would otherwise give its ordinary files, temporary files and
  /// databases to Administrators, and the ownership checks below would then
  /// refuse CloudSync's own objects. This changes only the default owner of
  /// this process; existing objects and the checks stay as they are.
  /// `main` calls it before creating anything; `user_sid` covers library use.
  pub fn own_created_objects()->Result<()>{
   static DONE:std::sync::Mutex<bool>=std::sync::Mutex::new(false);
   let mut done=DONE.lock().unwrap_or_else(|e|e.into_inner());
   if !*done{set_default_owner()?;*done=true;}
   Ok(())
  }
  fn set_default_owner()->Result<()>{
   use windows_sys::Win32::Security::{SetTokenInformation,TokenOwner,TOKEN_ADJUST_DEFAULT,TOKEN_OWNER};
   let user=token_user_sid()?;
   unsafe{
    let mut token:HANDLE=null_mut();
    ensure!(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)!=0,"cannot read process identity");
    let query=Handle(token);let mut n=0;
    let mut data=[0usize;32];
    ensure!(GetTokenInformation(query.0,TokenOwner,data.as_mut_ptr().cast(),std::mem::size_of_val(&data) as u32,&mut n)!=0,"cannot read default owner");
    let current=(*(data.as_ptr() as *const TOKEN_OWNER)).Owner;
    if !current.is_null()&&EqualSid(current,user.sid)!=0{return Ok(());}
    let mut token:HANDLE=null_mut();
    if OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_DEFAULT,&mut token)==0{return Err(std::io::Error::last_os_error()).context("cannot set the owner of new files")}
    let adjust=Handle(token);let owner=TOKEN_OWNER{Owner:user.sid};
    if SetTokenInformation(adjust.0,TokenOwner,(&owner as *const TOKEN_OWNER).cast(),size_of::<TOKEN_OWNER>() as u32)==0{
     return Err(std::io::Error::last_os_error()).context("cannot set the owner of new files")
    }
   }
   Ok(())
  }
  fn user_sid()->Result<UserSid>{own_created_objects()?;token_user_sid()}
  fn token_user_sid()->Result<UserSid>{unsafe{
   let mut token:HANDLE=null_mut();ensure!(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)!=0,"cannot read process identity");let token=Handle(token);
   let mut n=0;GetTokenInformation(token.0,TokenUser,null_mut(),0,&mut n);ensure!(n>0&&n<=65536,"invalid process SID size");
   let words=(n as usize+size_of::<usize>()-1)/size_of::<usize>();let mut data=vec![0usize;words];
   ensure!(GetTokenInformation(token.0,TokenUser,data.as_mut_ptr().cast(),n,&mut n)!=0,"cannot read process identity");
   let sid=(*(data.as_ptr() as *const TOKEN_USER)).User.Sid;ensure!(!sid.is_null()&&IsValidSid(sid)!=0,"invalid process SID");Ok(UserSid{_data:data,sid})
  }}
  fn sid_string()->Result<String>{let user=user_sid()?;sid_text(user.sid)}
  fn sid_text(sid:PSID)->Result<String>{unsafe{let mut ptr=null_mut();ensure!(ConvertSidToStringSidW(sid,&mut ptr)!=0&&!ptr.is_null(),"cannot encode SID");let _free=Local(ptr.cast());let mut n=0;while n<512&&*ptr.add(n)!=0{n+=1;}ensure!(n<512,"invalid SID string");let s=String::from_utf16(std::slice::from_raw_parts(ptr,n))?;ensure!(s.starts_with("S-")&&s.bytes().all(|b|b.is_ascii_digit()||b==b'S'||b==b'-'),"invalid SID string");Ok(s)}}
  pub fn ordinary(p:&Path,dir:bool)->Result<fs::Metadata>{let m=fs::symlink_metadata(p)?;let attrs=m.file_attributes();ensure!((if dir{m.is_dir()}else{m.is_file()})&&!m.file_type().is_symlink()&&attrs&(0x1000|0x40000|0x400000)==0&&(attrs&0x400==0||(crate::cloud_native::path_is_work_or_child(p)&&crate::cloud_native::is_local_excluded_path(p))),"unsafe local file type");Ok(m)}
  pub fn open_regular_read(p:&Path)->Result<File>{ordinary(p,false)?;let f=fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0,"unsafe opened regular file");Ok(f)}
  fn handle(p:&Path)->Result<File>{Ok(fs::OpenOptions::new().read(true).access_mode(READ_CONTROL|FILE_READ_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?)}
  /// Type, reparse state and identity of one opened object, under the same rules
  /// as `ordinary`. The handle does not follow links, so nothing can be swapped
  /// between the questions.
  pub fn handle_identity(f:&File,p:&Path,dir:bool)->Result<String>{unsafe{
   let mut i:BY_HANDLE_FILE_INFORMATION=std::mem::zeroed();ensure!(GetFileInformationByHandle(f.as_raw_handle() as _,&mut i)!=0,"cannot verify local file identity");
   ensure!((i.dwFileAttributes&0x10!=0)==dir&&i.dwFileAttributes&(0x1000|0x40000|0x400000)==0&&(i.dwFileAttributes&0x400==0||(crate::cloud_native::path_is_work_or_child(p)&&crate::cloud_native::is_local_excluded_handle(f))),"unsafe local file type");
   Ok(format!("{:08x}:{:08x}{:08x}",i.dwVolumeSerialNumber,i.nFileIndexHigh,i.nFileIndexLow))
  }}
  pub fn identity(p:&Path,dir:bool)->Result<String>{handle_identity(&handle(p)?,p,dir)}
  pub fn local_ntfs(p:&Path)->Result<()>{
   let q=if p.exists(){p}else{p.parent().context("new local root parent")?};
   // Follows links on purpose: the volume that holds the data is what counts.
   handle_local_ntfs(&fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_NO_RECALL).open(q).context("cannot identify local volume")?)
  }
  /// Volume of an opened object. Resolving its path to a mount point first costs
  /// about a millisecond per call. GetDriveTypeW reads the same device facts.
  fn handle_local_ntfs(f:&File)->Result<()>{
   use windows_sys::{Wdk::{Storage::FileSystem::{NtQueryVolumeInformationFile,FileFsDeviceInformation},System::SystemServices::FILE_FS_DEVICE_INFORMATION},Win32::{Storage::FileSystem::GetVolumeInformationByHandleW,System::IO::IO_STATUS_BLOCK}};
   let h=f.as_raw_handle() as HANDLE;let(mut device,mut status):(FILE_FS_DEVICE_INFORMATION,IO_STATUS_BLOCK)=unsafe{std::mem::zeroed()};let(mut fs_name,mut flags)=([0u16;64],0);
   ensure!(unsafe{NtQueryVolumeInformationFile(h,&mut status,(&mut device as *mut FILE_FS_DEVICE_INFORMATION).cast(),size_of::<FILE_FS_DEVICE_INFORMATION>() as u32,FileFsDeviceInformation)}==0,"cannot identify local volume");
   ensure!(unsafe{GetVolumeInformationByHandleW(h,null_mut(),0,null_mut(),null_mut(),&mut flags,fs_name.as_mut_ptr(),fs_name.len() as u32)}!=0,"cannot inspect local filesystem");
   let n=fs_name.iter().position(|x|*x==0).context("invalid filesystem name")?;
   local_volume(device.DeviceType,device.Characteristics,&String::from_utf16(&fs_name[..n])?,flags)
  }
  fn local_volume(device:u32,characteristics:u32,name:&str,flags:u32)->Result<()>{
   use windows_sys::{Wdk::System::SystemServices::{FILE_FLOPPY_DISKETTE,FILE_REMOTE_DEVICE,FILE_REMOTE_DEVICE_VSMB,FILE_REMOVABLE_MEDIA},Win32::Storage::FileSystem::FILE_DEVICE_DISK};
   ensure!(device==FILE_DEVICE_DISK&&characteristics&(FILE_REMOTE_DEVICE|FILE_REMOTE_DEVICE_VSMB|FILE_REMOVABLE_MEDIA|FILE_FLOPPY_DISKETTE)==0,"managed mode requires local fixed volume");
   ensure!(name.eq_ignore_ascii_case("NTFS")&&flags&FILE_PERSISTENT_ACLS!=0&&flags&FILE_SUPPORTS_HARD_LINKS!=0,"managed mode requires local NTFS with ACL and immutable-link support");
   Ok(())
  }
  /// Identity, volume and private ACL of one opened object.
  fn private_handle(p:&Path,dir:bool,protected:bool)->Result<String>{let f=handle(p)?;let id=handle_identity(&f,p,dir)?;handle_local_ntfs(&f)?;private_acl_handle(&f,protected)?;Ok(id)}
  fn private_acl(p:&Path,dir:bool,protected:bool)->Result<()>{private_handle(p,dir,protected).map(drop)}
  /// As `private_dir`, and returns the identity of the directory it checked.
  pub fn private_dir_identity(p:&Path)->Result<String>{private_handle(p,true,true)}
  #[cfg(test)]#[test]fn local_volume_rules_reject_every_other_kind(){
   let all=FILE_PERSISTENT_ACLS|FILE_SUPPORTS_HARD_LINKS;assert!(local_volume(7,0,"ntfs",all).is_ok());
   // device types 2, 0x14 and 0x24: CD-ROM, network file system, virtual disk
   for (case,device,characteristics,name,flags) in [("removable",7,1,"NTFS",all),("floppy",7,4,"NTFS",all),("remote",7,0x10,"NTFS",all),("remote vsmb",7,0x80000,"NTFS",all),("cd",2,0,"NTFS",all),("network",0x14,0,"NTFS",all),("virtual",0x24,0,"NTFS",all),
     ("fat",7,0,"FAT32",all),("refs",7,0,"ReFS",all),("unnamed",7,0,"",all),("no ACL",7,0,"NTFS",FILE_SUPPORTS_HARD_LINKS),("no hard links",7,0,"NTFS",FILE_PERSISTENT_ACLS)]{assert!(local_volume(device,characteristics,name,flags).is_err(),"{case}");}
   // A query that fails is a refusal: NUL is a device without a volume.
   assert!(handle_local_ntfs(&File::open("NUL").unwrap()).is_err());
  }
  // The former rule, by mount point path, for every drive of this machine.
  #[cfg(test)]#[test]fn local_volume_by_handle_agrees_with_the_mount_point(){
   use windows_sys::Win32::Storage::FileSystem::{GetVolumePathNameW,GetVolumeInformationW,GetDriveTypeW};
   let by_path=|p:&Path|unsafe{let w=wide(p);let mut mount=[0u16;32768];let(mut name,mut flags)=([0u16;64],0);
    GetVolumePathNameW(w.as_ptr(),mount.as_mut_ptr(),mount.len() as u32)!=0&&GetDriveTypeW(mount.as_ptr())==3&&GetVolumeInformationW(mount.as_ptr(),null_mut(),0,null_mut(),null_mut(),&mut flags,name.as_mut_ptr(),name.len() as u32)!=0
     &&String::from_utf16_lossy(&name).trim_end_matches('\0').eq_ignore_ascii_case("NTFS")&&flags&FILE_PERSISTENT_ACLS!=0&&flags&FILE_SUPPORTS_HARD_LINKS!=0};
   let t=tempfile::tempdir().unwrap();assert!(by_path(t.path())&&local_ntfs(t.path()).is_ok()&&local_ntfs(&t.path().join("new")).is_ok());
   for d in b'A'..=b'Z'{let p=PathBuf::from(format!("{}:\\",d as char));if p.exists(){assert_eq!(local_ntfs(&p).is_ok(),by_path(&p),"{}",p.display());}}
  }
  #[cfg(test)] mod hosted_owner_diagnostic{use super::*;include!("managed_local_security/hosted_owner_diagnostic.rs");}
  // Diagnostics only for the three explicit owned preview fixtures. This uses
  // the owner already returned on the held object, never a new pathname or SID log.
  #[cfg(test)] fn fixture_preview_owner_diagnostic(owner:PSID,user:PSID){
   use windows_sys::Win32::Security::{TokenOwner,TOKEN_OWNER};
   let current=std::thread::current();
   if !matches!(current.name(),Some("preview_pack::private_stage_tests::preview_plaintext_stage_created_private_before_source_bytes"|"preview_pack::private_stage_tests::preview_uncertain_input_identity_keeps_owned_fixture_and_replacement"|"preview_pack::real_local_preview_batch_tests::local_repository_two_directory_preview_batch_reopen_resize_and_retention")){return;}
   unsafe{
    let mut token:HANDLE=null_mut();
    if OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)==0{eprintln!("PREVIEW_PRIVATE_OWNER_DIAGNOSTIC owner_matches_user=0 default_owner_available=0 stage=token_open");return;}
    let token=Handle(token);let mut n=0;
    GetTokenInformation(token.0,TokenOwner,null_mut(),0,&mut n);
    if n<size_of::<TOKEN_OWNER>() as u32||n>65536{eprintln!("PREVIEW_PRIVATE_OWNER_DIAGNOSTIC owner_matches_user=0 default_owner_available=0 stage=token_owner_size");return;}
    let words=(n as usize+size_of::<usize>()-1)/size_of::<usize>();let mut data=vec![0usize;words];
    if GetTokenInformation(token.0,TokenOwner,data.as_mut_ptr().cast(),n,&mut n)==0{eprintln!("PREVIEW_PRIVATE_OWNER_DIAGNOSTIC owner_matches_user=0 default_owner_available=0 stage=token_owner_query");return;}
    let default=(*(data.as_ptr() as *const TOKEN_OWNER)).Owner;
    if default.is_null()||IsValidSid(default)==0||IsValidSid(owner)==0{eprintln!("PREVIEW_PRIVATE_OWNER_DIAGNOSTIC owner_matches_user=0 default_owner_available=0 stage=owner_validation");return;}
    eprintln!("PREVIEW_PRIVATE_OWNER_DIAGNOSTIC owner_matches_user=0 default_owner_available=1 owner_matches_token_default={} token_default_matches_user={} owner_is_builtin_admins={} owner_is_local_system={}",
     u8::from(EqualSid(owner,default)!=0),u8::from(EqualSid(default,user)!=0),u8::from(IsWellKnownSid(owner,WinBuiltinAdministratorsSid)!=0),u8::from(IsWellKnownSid(owner,WinLocalSystemSid)!=0));
   }
  }
  // Only a freshly generated managed decoder input can have the actual
  // elevated default Administrators owner. Keep every normal private gate
  // exact TokenUser; never accept another general owner or weaker DACL.
  fn decoder_default_owner_matches(owner:PSID)->Result<bool>{
   use windows_sys::Win32::Security::{TokenOwner,TOKEN_OWNER};
   unsafe{
    if IsValidSid(owner)==0||IsWellKnownSid(owner,WinBuiltinAdministratorsSid)==0{return Ok(false)}
    let mut token:HANDLE=null_mut();ensure!(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)!=0,"cannot read decoder owner identity");
    let token=Handle(token);let mut n=0;
    GetTokenInformation(token.0,TokenOwner,null_mut(),0,&mut n);
    ensure!(n>=size_of::<TOKEN_OWNER>() as u32&&n<=65536,"invalid decoder default owner size");
    let mut data=vec![0usize;(n as usize+size_of::<usize>()-1)/size_of::<usize>()];
    ensure!(GetTokenInformation(token.0,TokenOwner,data.as_mut_ptr().cast(),n,&mut n)!=0,"cannot read decoder default owner");
    let default=(*(data.as_ptr() as *const TOKEN_OWNER)).Owner;
    ensure!(!default.is_null()&&IsValidSid(default)!=0,"invalid decoder default owner");
    Ok(EqualSid(default,owner)!=0)
   }
  }
  fn private_acl_handle(file:&File,protected:bool)->Result<()>{private_acl_handle_qualified(file,protected,false).map(|_|())}
  fn private_acl_handle_qualified(file:&File,protected:bool,decoded_default:bool)->Result<bool>{let user=user_sid()?;
   unsafe{
    let(mut owner,mut acl,mut sd):(PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut());
    let error=GetSecurityInfo(file.as_raw_handle() as _,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&mut owner,null_mut(),&mut acl,null_mut(),&mut sd);
    let _descriptor=Local(sd);ensure!(error==0&&!sd.is_null()&&!owner.is_null()&&!acl.is_null(),"local ACL unavailable");
    #[cfg(test)] if protected&&EqualSid(owner,user.sid)==0{fixture_preview_owner_diagnostic(owner,user.sid);}
    #[cfg(test)] crate::local_apply_executor::bootstrap_diag::owner(EqualSid(owner,user.sid)!=0);
    let owned_by_user=EqualSid(owner,user.sid)!=0;
    ensure!(owned_by_user||(decoded_default&&!protected&&decoder_default_owner_matches(owner)?),"managed directory must be owned by current user");
    let(mut control,mut revision)=(0u16,0u32);ensure!(GetSecurityDescriptorControl(sd,&mut control,&mut revision)!=0&&(!protected||control&SE_DACL_PROTECTED!=0),"managed ACL not protected");
    let count=(*acl).AceCount;ensure!(count>0&&count<=64,"unsupported directory ACL");
    let mut found=false;
    for j in 0..count{let mut ace=null_mut();ensure!(GetAce(acl,j as u32,&mut ace)!=0&&!ace.is_null(),"cannot inspect directory ACL");
     let h=&*(ace as *const ACE_HEADER);ensure!(h.AceType as u32==ACCESS_ALLOWED_ACE_TYPE&&h.AceSize as usize>=size_of::<ACCESS_ALLOWED_ACE>(),"unexpected directory ACL entry");
     let a=&*(ace as *const ACCESS_ALLOWED_ACE);let sid=std::ptr::addr_of!(a.SidStart).cast_mut().cast();
     ensure!(IsValidSid(sid)!=0&&GetLengthSid(sid) as usize+std::mem::offset_of!(ACCESS_ALLOWED_ACE,SidStart)<=h.AceSize as usize,"invalid directory ACL SID");
     let owner=EqualSid(sid,user.sid)!=0;if owner{found=true;}
     ensure!(owner||IsWellKnownSid(sid,WinLocalSystemSid)!=0||IsWellKnownSid(sid,WinBuiltinAdministratorsSid)!=0,"managed directory ACL grants another principal");
    }
    ensure!(found,"managed directory has no owner permission");Ok(owned_by_user)
   }
  }

  pub fn private_dir(p:&Path)->Result<()>{private_acl(p,true,true)}
  pub fn private_file_locked(f:&File)->Result<()>{let _=locked_id(f)?;private_acl_handle(f,false)}
  pub fn private_file(p:&Path)->Result<()>{private_acl(p,false,false)}
  pub fn ensure_hidden(p:&Path)->Result<()>{let m=ordinary(p,true)?;ensure!(m.file_attributes()&2!=0,"managed index is not hidden");Ok(())}
  pub fn mark_hidden(p:&Path)->Result<()>{ordinary(p,true)?;let w=wide(p);unsafe{let old=windows_sys::Win32::Storage::FileSystem::GetFileAttributesW(w.as_ptr());ensure!(old!=u32::MAX,"cannot inspect managed index attributes");ensure!(windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(w.as_ptr(),(old&!16)|2)!=0,"cannot hide managed index");}ensure_hidden(p)}
  pub fn exclusive_lock(p:&Path)->Result<File>{
   use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
   let abs=if p.is_absolute(){p.to_path_buf()}else{std::path::absolute(p)?};
   let f=match create_native_fresh_child(&abs,0,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL){
    Ok(f)=>f,
    Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{
     fs::OpenOptions::new().read(true).write(true).create(false).truncate(false).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&abs)?
    }
    Err(e)=>return Err(e.into()),
   };
   let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0,"unsafe managed sync lock");Ok(f)
  }
  /// Explicit newly-created owner state only. No existing-lock fallback.
  #[doc(hidden)]
  pub fn create_owner_lock_new(p:&Path)->Result<File>{
   use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
   ensure!(p.is_absolute(),"new owner lock path is not absolute");
   let file=create_native_fresh_child(p,0,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL)?;
   let _=locked_id(&file)?;locked_path_matches(&file,p)?;private_file_locked(&file)?;Ok(file)
  }
  // Observe an already initialized managed index under its exact lock; never
  // create/recreate a missing sync.lock from a read-only selection review.
  pub fn existing_exclusive_lock(p:&Path)->Result<File>{ordinary(p,false)?;let before=identity(p,false)?;let f=fs::OpenOptions::new().read(true).write(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;ensure!(locked_id(&f)?==before,"managed existing sync lock identity changed");locked_path_matches(&f,p)?;Ok(f)}
  pub fn move_no_replace(from:&Path,to:&Path)->Result<()>{ordinary(from,false)?;ordinary(to.parent().context("archive parent")?,true)?;unsafe{if windows_sys::Win32::Storage::FileSystem::MoveFileExW(wide(from).as_ptr(),wide(to).as_ptr(),0)==0{return Err(std::io::Error::last_os_error().into())}}Ok(())}

  // The managed replacement path is current-user-owned and same-volume. The
  // source is locked against writers, deletes and renames until the handle
  // itself is relocated. No security descriptor is modified.
  pub fn locked_path_matches(f:&File,p:&Path)->Result<()>{locked_path_matches_in_cloud_root(f,p,None)}
  pub(crate) fn locked_path_matches_in_cloud_root(f:&File,p:&Path,cloud_root:Option<&Path>)->Result<()>{
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let parent=p.parent().context("locked parent")?;
    if let Some(root)=cloud_root{
      let m=fs::symlink_metadata(parent)?;let attrs=m.file_attributes();
      ensure!(m.is_dir()&&!m.file_type().is_symlink()&&attrs&(0x1000|0x40000|0x400000)==0,"unsafe local file type");
      if attrs&0x400!=0{
        let h=handle(parent)?;
        ensure!(crate::model::has_cloud_filter_tag(&h)&&crate::cloud_native::owned_root(root).unwrap_or(false),"unsafe local file type");
      }
    }else{ordinary(parent,true)?;}
    let expected=parent.canonicalize()?.join(p.file_name().context("locked leaf")?);let expected=expected.as_os_str().encode_wide().collect::<Vec<_>>();let mut actual=vec![0u16;32768];let n=unsafe{GetFinalPathNameByHandleW(f.as_raw_handle() as _,actual.as_mut_ptr(),actual.len() as u32,0)} as usize;ensure!(n>0&&n<actual.len(),"locked path unavailable");let fold=|c:u16|if (65..=90).contains(&c){c+32}else{c};ensure!(n==expected.len()&&actual[..n].iter().copied().map(fold).eq(expected.into_iter().map(fold)),"locked path identity changed");Ok(())
  }

  // This read-only observation lease is deliberately separate from the
  // move/delete helpers. It excludes placeholders and holds ordinary parent
  // directories plus the exact file against rename/delete/write while hashing.
  const PREVIEW_OFFLINE_OR_RECALL:u32=0x1000|0x40000|0x400000;
  // Only an in-process pre-journal restore-copy failure may use this proof.
  // Keep the created object even if the optional identity proof fails after
  // CREATE_NEW. Never reopen a pathname for DELETE or make DELETE mandatory.
  pub struct RestoreStageDisposition {
   path:PathBuf,id:String,ancestors:Vec<(PathBuf,File,String)>,
  }
  impl RestoreStageDisposition {
   pub fn clear_failed_copy(&self,w:&crate::model::Workspace,stage:&File)->Result<()> {
    ensure!(self.path.parent()==Some(w.work.as_path()),"restore stage parent changed");
    w.verify()?;
    for (path,held,id) in &self.ancestors {
     ensure!(preview_directory_handle_id(held)?==*id&&identity(path,true)?==*id,"restore stage ancestor changed");
    }
    ensure!(locked_id(stage)?==self.id,"restore stage identity changed");
    locked_path_matches(stage,&self.path)?;
    delete_locked(stage)
   }
  }
  pub fn try_create_restore_stage(w:&crate::model::Workspace,p:&Path)->Option<(File,Option<RestoreStageDisposition>)>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE,DELETE};
   // All qualification is optional. The legacy create_new path remains the
   // fallback, including on filesystems or ACLs without these capabilities.
   let parents=(||->Result<Vec<(PathBuf,File,String)>>{
    ensure!(p.parent()==Some(w.work.as_path())&&p.file_name().and_then(|n|n.to_str()).and_then(|n|n.strip_prefix("restore-")).is_some_and(|id|id.len()==32&&id.bytes().all(|b|b.is_ascii_hexdigit()&&!b.is_ascii_uppercase())),"not an owned restore stage name");
    w.verify()?;local_ntfs(&w.work)?;
    ensure!(w.work.canonicalize()?==w.work,"restore stage parent not canonical");
    let mut chain:Vec<_>=w.work.ancestors().collect();chain.reverse();
    let mut held=Vec::new();
    for directory in chain {
     let id=identity(directory,true)?;
     let f=crate::model::ordinary_directory_lease(directory)?;
     ensure!(preview_directory_handle_id(&f)?==id&&identity(directory,true)?==id,"restore stage ancestor changed");
     held.push((directory.to_owned(),f,id));
    }
    w.verify()?;Ok(held)
   })().ok()?;
   let owner=sid_string().ok()?;
   let descriptor:Vec<u16>=format!("O:{owner}").encode_utf16().chain(Some(0)).collect();
   let stage=unsafe{
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL}};
    let mut sd=null_mut();
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())==0||sd.is_null(){return None;}
    let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_WRITE|DELETE,0,&attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL,null_mut());
    if h==INVALID_HANDLE_VALUE{return None;}
    File::from_raw_handle(h as _)
   };
   // No '?' on identity verification after successful creation: its failure
   // must not discard the created object or consume the ordinary success path.
   let proof=(||->Result<RestoreStageDisposition>{
    let id=locked_id(&stage)?;
    ensure!(id.split_once(':').is_some_and(|(volume,file)|volume!="00000000"&&file!="0000000000000000"),"restore stage identity unavailable");
    locked_path_matches(&stage,p)?;w.verify()?;
    Ok(RestoreStageDisposition{path:p.to_owned(),id,ancestors:parents})
   })().ok();
   Some((stage,proof))
  }
  pub struct PreviewMetadataReadLease {file:File,path:PathBuf,id:String,ancestors:Vec<(PathBuf,File,String)>}
  fn preview_directory_handle_id(f:&File)->Result<String>{unsafe{
   let mut i:BY_HANDLE_FILE_INFORMATION=std::mem::zeroed();
   ensure!(GetFileInformationByHandle(f.as_raw_handle() as _,&mut i)!=0&&i.dwFileAttributes&0x410==0x10,"unsafe preview ancestor handle");
   Ok(format!("{:08x}:{:08x}{:08x}",i.dwVolumeSerialNumber,i.nFileIndexHigh,i.nFileIndexLow))
  }}
  impl PreviewMetadataReadLease {
   pub fn file(&mut self)->&mut File{&mut self.file}
   pub fn verify(&self)->Result<()> {
    for (p,f,id) in &self.ancestors{ensure!(preview_directory_handle_id(f)?==*id&&identity(p,true)?==*id,"preview ancestor changed");}
    let m=self.file.metadata()?;
    ensure!(m.is_file()&&m.file_attributes()&(0x400|PREVIEW_OFFLINE_OR_RECALL)==0&&locked_id(&self.file)?==self.id&&identity(&self.path,false)?==self.id,"preview source identity/residency changed");
    locked_path_matches(&self.file,&self.path)
   }
  }
  pub fn open_preview_metadata_read(root:&Path,p:&Path)->Result<PreviewMetadataReadLease>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_LIST_DIRECTORY,FILE_SHARE_READ,FILE_SHARE_WRITE};
   ensure!(p!=root&&p.starts_with(root)&&root.canonicalize()?==root,"preview source outside canonical workspace");
   local_ntfs(root)?;let mut parents:Vec<_>=p.parent().context("preview parent")?.ancestors().take_while(|x|x.starts_with(root)).collect();
   ensure!(parents.last().copied()==Some(root),"preview workspace ancestor unavailable");parents.reverse();let mut ancestors=Vec::new();
   for d in parents{
    ordinary(d,true)?;let expected=identity(d,true)?;
    let f=fs::OpenOptions::new().read(true).access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(d)?;
    ensure!(preview_directory_handle_id(&f)?==expected&&identity(d,true)?==expected,"preview ancestor acquisition changed");ancestors.push((d.to_path_buf(),f,expected));
   }
   let m=ordinary(p,false)?;ensure!(m.file_attributes()&PREVIEW_OFFLINE_OR_RECALL==0,"preview source not fully local");
   let expected=identity(p,false)?;
   let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   let lease=PreviewMetadataReadLease{file,path:p.to_path_buf(),id:expected,ancestors};lease.verify()?;Ok(lease)
  }
  // Narrow same-parent acknowledgement fence: directory handles retain the
  // ordinary names, not an exclusive workspace lock. No new native API.
  // The live replacement file is already share(0); never reopen that file.
  pub struct ReplacementAckParentLease{parent:PathBuf,ancestors:Vec<(PathBuf,File,String)>}
  impl ReplacementAckParentLease{
   pub fn open(root:&Path,root_id:&str,leaf:&Path,parent_id:&str)->Result<Self>{
    ensure!(leaf!=root&&leaf.starts_with(root)&&root.canonicalize()?==root,"ack outside canonical workspace");
    local_ntfs(root)?;
    let parent=leaf.parent().context("ack parent missing")?.to_owned();
    let mut names:Vec<_>=parent.ancestors().take_while(|p|p.starts_with(root)).collect();
    ensure!(names.last().copied()==Some(root),"ack root unavailable");
    names.reverse();let mut ancestors=Vec::new();
    for path in names{
     ordinary(path,true)?;let id=identity(path,true)?;
     if path==root{ensure!(id==root_id,"ack root changed");}
     if path==parent.as_path(){ensure!(id==parent_id,"ack parent changed");}
     let file=crate::model::ordinary_directory_lease(path)?;
     ensure!(preview_directory_handle_id(&file)?==id&&identity(path,true)?==id,"ack ancestor acquisition changed");
     ancestors.push((path.to_owned(),file,id));
    }
    let lease=Self{parent,ancestors};lease.verify()?;Ok(lease)
   }
   fn verify(&self)->Result<()>{
    ensure!(!self.ancestors.is_empty(),"ack ancestor unavailable");
    for (p,f,id) in &self.ancestors{
     ensure!(preview_directory_handle_id(f)?==*id&&identity(p,true)?==*id,"ack ancestor changed");
    }Ok(())
   }
   pub fn verify_leaf(&self,path:&Path,file:&File)->Result<()>{
    self.verify()?;ensure!(path.parent()==Some(self.parent.as_path()),"ack leaf outside held parent");
    let _=locked_id(file)?;locked_path_matches(file,path)
   }
   pub(crate) fn open_recovery_leaf(&self,path:&Path)->Result<File>{
    use windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ;
    self.verify()?;ensure!(path.parent()==Some(self.parent.as_path()),"ack leaf outside held parent");
    ordinary(path,false)?;
    // Recovery does not need DELETE or WRITE access to the new file.
    let file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    self.verify_leaf(path,&file)?;Ok(file)
   }
  }
  pub fn open_move_locked(p:&Path,create:bool)->Result<File>{
   open_move_handle(p,create,0)
  }
  pub fn open_move_io(p:&Path,create:bool)->Result<cloudsync_transfer_io::file::Exclusive>{
   let file=open_move_handle(p,create,windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED)?;
   // SAFETY: this is the original exclusive overlapped handle and has no prior I/O association.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }
  /// Reopen an acknowledged owned random-write candidate, not a generic
  /// move/cleanup source. The caller's existing durable owner receipt must
  /// verify the actual held handle before writable capability can escape.
  /// Never creates, truncates, follows a reparse point, or changes ACL.
  #[doc(hidden)]
  pub fn reopen_owned_random_stage_io(p:&Path,verify:impl FnOnce(&File)->Result<()>)->Result<cloudsync_transfer_io::file::Exclusive>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE,FILE_FLAG_OVERLAPPED};
   ordinary(p,false)?;
   let file=fs::OpenOptions::new().read(true).write(false).create_new(false).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE)
    .share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OVERLAPPED).open(p)?;
   let m=file.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0,"unsafe retained random stage");
   let _=locked_id(&file)?;locked_path_matches(&file,p)?;verify(&file)?;
   // SAFETY: exact exclusive overlapped handle, no earlier I/O port.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }
  /// Create a fresh protected current-user-private payload on the final
  /// volume for an explicitly authorized no-replace publication. Unlike an
  /// ordinary inherited-ACL stage, a crash cannot expose decrypted partial
  /// bytes to principals that merely have access to the destination folder.
  /// No existing file or its ACL can be changed by this constructor.
  pub fn create_private_final_stage_io(p:&Path)->Result<cloudsync_transfer_io::file::Exclusive>{
   let file=open_move_handle_with_acl(p,true,windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED,true)?;
   private_acl_handle(&file,true)?;
   // SAFETY: exclusive CREATE_NEW overlapped handle, not associated elsewhere.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }
  fn open_move_handle(p:&Path,create:bool,flags:u32)->Result<File>{
   open_move_handle_with_acl(p,create,flags,false)
  }
  fn open_move_handle_with_acl(p:&Path,create:bool,flags:u32,protected_private:bool)->Result<File>{
   use std::os::windows::io::FromRawHandle;
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE}};
   let f=if !create{
    ordinary(p,false)?;
    fs::OpenOptions::new().read(true).write(false).create_new(false).access_mode(FILE_GENERIC_READ|DELETE).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|flags).open(p)?
   }else{
    ordinary(p.parent().context("stage parent")?,true)?;
    let owner=sid_string()?;
    let descriptor=if protected_private{
        format!("O:{owner}D:P(A;;FA;;;{owner})(A;;FA;;;SY)(A;;FA;;;BA)")
    }else{format!("O:{owner}")};
    let descriptor:Vec<u16>=descriptor.encode_utf16().chain(Some(0)).collect();
    unsafe{
     let mut sd=null_mut();
     ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"cannot prepare current-user stage owner");
     let _descriptor=Local(sd);
     let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
     let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,&attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL|flags,null_mut());
     if h==INVALID_HANDLE_VALUE{return Err(std::io::Error::last_os_error().into())}
     File::from_raw_handle(h as _)
    }
   };
   let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&0x400==0,"unsafe locked file");let _=locked_id(&f)?;locked_path_matches(&f,p)?;Ok(f)
  }
  // Private child creation only: set the current-user owner at CREATE_NEW.
  // No group/DACL supplied: normal Windows inheritance remains in effect,
  // and the existing held-file qualification still runs before any bytes.
  fn create_current_user_private_child(p:&Path,access:u32,share:u32,flags:u32)->std::io::Result<File>{
   use std::{io,os::windows::io::FromRawHandle};
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,FILE_ATTRIBUTE_TEMPORARY}};
   let invalid=||io::Error::other("private child qualification failed");
   let parent=p.parent().filter(|_|p.is_absolute()&&p.file_name().is_some()).ok_or_else(invalid)?;
   private_dir(parent).map_err(|_|invalid())?;
   let parent_id=identity(parent,true).map_err(|_|invalid())?;
   let parent_lease=crate::model::ordinary_directory_lease(parent).map_err(|_|invalid())?;
   let verify_parent=||->Result<()>{
    ensure!(preview_directory_handle_id(&parent_lease)?==parent_id&&identity(parent,true)?==parent_id,"private parent identity changed");
    private_dir(parent)
   };
   verify_parent().map_err(|_|invalid())?;
   let owner=sid_string().map_err(|_|invalid())?;
   let descriptor:Vec<u16>=format!("O:{owner}").encode_utf16().chain(Some(0)).collect();
   let file=unsafe{
    let mut sd=null_mut();
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())==0||sd.is_null(){
     return Err(invalid());
    }
    let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    // NORMAL is valid only in the absence of another file attribute.
    let attributes=if flags&FILE_ATTRIBUTE_TEMPORARY!=0{flags}else{flags|FILE_ATTRIBUTE_NORMAL};
    let h=CreateFileW(wide(p).as_ptr(),access,share,&attrs,CREATE_NEW,attributes,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error())}
    File::from_raw_handle(h as _)
   };
   // On a failed postcondition retain the newly created empty leaf. Do not
   // retry, change its ACL, or delete by name after uncertain identity.
   let verified=(||->Result<()>{
    ensure!(file.metadata()?.len()==0,"private child not empty");
    private_file_locked(&file)?;locked_path_matches(&file,p)?;verify_parent()
   })();
   verified.map_err(|_|invalid())?;
   Ok(file)
  }
  pub fn create_preview_render_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE};
   // Keep the tempfile writer's existing rights and sharing, including
   // delete sharing needed by its verified read-only transition.
   let path=if p.is_absolute(){p.to_path_buf()}else{std::path::absolute(p)?};
   create_current_user_private_child(&path,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  // LocalApply's own new scope marker: explicit TokenUser owner at CREATE_NEW.
  // Do not re-own existing markers, or change inherited group/DACL.
  pub(crate) fn create_localapply_scope_marker(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE};
   let parent=p.parent();
   let binding=parent.and_then(Path::file_name).and_then(|s|s.to_str());
   let namespace=parent.and_then(Path::parent).and_then(Path::file_name).and_then(|s|s.to_str());
   if p.file_name().and_then(|s|s.to_str())!=Some("scope-v2.json")||namespace!=Some(".cloudsync-localapply-history-v2")
    ||!binding.is_some_and(crate::local_apply_contract::hex){return Err(std::io::Error::other("LocalApply scope marker name refused"));}
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,0,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  // Product-owned generated operation directories retain ordinary identity
  // leases. The private leaf, not the temporary outer container, is used for
  // content. Elevated default ownership never substitutes for the user check.
  pub fn hold_managed_operation_directory(p:&Path)->Result<File>{
   let id=identity(p,true)?;
   let held=crate::model::ordinary_directory_lease(p)?;
   ensure!(preview_directory_handle_id(&held)?==id&&identity(p,true)?==id,"managed operation directory changed");
   Ok(held)
  }
  // Only a new managed decoded copy in the owned generated private operation
  // directory. The existing decoded object is never re-owned or mutated.
  pub fn create_managed_decoded_copy_child(p:&Path,exclusive:bool)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE};
   let parent=p.parent();let outer=parent.and_then(Path::parent);
   let operation=outer.and_then(Path::file_name).and_then(|s|s.to_str());
   let stage=outer.and_then(Path::parent).and_then(Path::file_name).and_then(|s|s.to_str());
   if p.file_name().and_then(|s|s.to_str())!=Some("verified-decoded-copy")||parent.and_then(Path::file_name).and_then(|s|s.to_str())!=Some("private")
     ||stage!=Some("stage")||!operation.is_some_and(|s|s.starts_with("operation-")&&s.len()>"operation-".len()){
    return Err(std::io::Error::other("managed decoded copy name refused"));
   }
   let share=if exclusive{0}else{FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE};
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,share,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  /// Fresh materialization owns one same-parent stage, private from CREATE_NEW.
  /// Never re-own or restrict an existing user file; no bytes before checks.
  pub fn create_managed_fresh_private_locked(p:&Path)->Result<File>{
   use std::os::windows::io::FromRawHandle;
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE}};
   ensure!(p.file_name().and_then(|x|x.to_str()).and_then(|x|x.strip_prefix(".cloudsync-managed-stage-")).and_then(|x|x.strip_suffix(".tmp")).is_some_and(|x|x.len()==64&&x.bytes().all(|b|b.is_ascii_hexdigit())),"fresh materialization private stage name refused");
   let parent=p.parent().context("fresh stage parent")?;ordinary(parent,true)?;local_ntfs(parent)?;
   let user=sid_string()?;let sddl:Vec<u16>=format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)").encode_utf16().chain(Some(0)).collect();
   unsafe{let mut sd=null_mut();ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"cannot prepare fresh private stage ACL");let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,&attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(std::io::Error::last_os_error().into())}
    let f=File::from_raw_handle(h as _);private_file_locked(&f)?;locked_path_matches(&f,p)?;Ok(f)
   }
  }
  pub fn managed_decoded_copy_binding(f:&File,p:&Path)->Result<()>{locked_path_matches(f,p)}
  // A verified decoder's newly created private candidate is the final
  // object. Acquire only that candidate for publication, never an existing
  // user leaf. Remove the transient-file attribute on the held identity
  // rather than recreating/copying it or modifying pathname metadata.
  pub fn open_managed_decoded_for_publication(p:&Path)->Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_WRITE_ATTRIBUTES,FILE_ATTRIBUTE_TEMPORARY,FILE_ATTRIBUTE_NORMAL,FILE_BASIC_INFO,FileBasicInfo,SetFileInformationByHandle};
   let f=fs::OpenOptions::new().read(true).access_mode(FILE_GENERIC_READ|DELETE|FILE_WRITE_ATTRIBUTES).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   ensure!(managed_decoded_input_owner(&f,p)?,"decoded source owner mismatch; no copy fallback");
   let old=f.metadata()?.file_attributes();
   if old&FILE_ATTRIBUTE_TEMPORARY!=0{
    let attrs=old&!FILE_ATTRIBUTE_TEMPORARY;let info=FILE_BASIC_INFO{CreationTime:0,LastAccessTime:0,LastWriteTime:0,ChangeTime:0,FileAttributes:if attrs==0{FILE_ATTRIBUTE_NORMAL}else{attrs}};
    if unsafe{SetFileInformationByHandle(f.as_raw_handle() as _,FileBasicInfo,(&info as *const FILE_BASIC_INFO).cast(),std::mem::size_of::<FILE_BASIC_INFO>() as u32)}==0{return Err(std::io::Error::last_os_error().into())}
    ensure!(f.metadata()?.file_attributes()&FILE_ATTRIBUTE_TEMPORARY==0,"decoded candidate retains temporary attribute");
   }
   locked_path_matches(&f,p)?;Ok(f)
  }
  // The caller holds the exact ManagedStage and authenticated VerifiedObject.
  // Validate only the actual NamedTempFile leaf. Wrong owner/DACL is not a
  // reason to copy: accept exact user or actual default BUILTIN Administrators
  // only with the same strict DACL checks, then report whether a copy is needed.
  pub fn managed_decoded_input_owner(f:&File,p:&Path)->Result<bool>{
   let parent=p.parent().context("decoded input parent")?;let outer=parent.parent().context("decoded operation parent")?;
    ensure!(p.file_name().and_then(|s|s.to_str()).is_some_and(|s| (s.starts_with(".tmp")&&s.len()>4)||s.strip_prefix("wire-").and_then(|x|x.strip_suffix(".tmp")).is_some_and(|x|x.len()==32&&x.bytes().all(|b|b.is_ascii_hexdigit())))
    &&parent.file_name().and_then(|s|s.to_str())==Some("private")
    &&outer.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("operation-")&&s.len()>"operation-".len())
    &&outer.parent().and_then(Path::file_name).and_then(|s|s.to_str())==Some("stage"),"unbound managed decoded input");
   private_dir(parent)?;let _=locked_id(f)?;locked_path_matches(f,p)?;
   private_acl_handle_qualified(f,false,true)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_managed_decoded_foreign_acl(p:&Path)->Result<File>{
   use std::os::windows::io::FromRawHandle;
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE}};
   ensure!(p.file_name().and_then(|s|s.to_str())==Some(".tmp-foreign-decoder-fixture"),"decoder fixture name refused");
   private_dir(p.parent().context("fixture decoded parent")?)?;
   let user=sid_string()?;let sddl:Vec<u16>=format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;S-1-5-21-123456789-987654321-123456789-98765)").encode_utf16().chain(Some(0)).collect();
   unsafe{let mut sd=null_mut();ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"fixture decoder ACL");
    let _sd=Local(sd);let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,&attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(std::io::Error::last_os_error().into())}Ok(File::from_raw_handle(h as _))}
  }
  pub fn create_managed_history_copy_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_GENERIC_WRITE};
   let parent=p.parent();
   let outer=parent.and_then(Path::parent);
   let operation=outer.and_then(Path::file_name).and_then(|s|s.to_str());
   let stage=outer.and_then(Path::parent).and_then(Path::file_name).and_then(|s|s.to_str());
   if p.file_name().and_then(|s|s.to_str())!=Some("history-copy")||parent.and_then(Path::file_name).and_then(|s|s.to_str())!=Some("private")
    ||stage!=Some("stage")||!operation.is_some_and(|s|s.starts_with("operation-")&&s.len()>"operation-".len()){
    return Err(std::io::Error::other("managed history copy name refused"));
   }
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  pub fn create_wps_history_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE};
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  // A new machine-registration witness must be owned by TokenUser even
  // when an elevated token defaults new objects to BUILTIN\Administrators.
  // Keep the old read/write, share-read, no-follow, write-through rights.
  // No existing witness or directory security descriptor is ever modified.
  pub fn create_machine_pending_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH};
   let valid=p.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_suffix(".pending"))
     .is_some_and(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')));
   if !valid{return Err(std::io::Error::other("machine pending name refused"))}
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
  }
  pub fn create_wps_recovery_journal(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::{Foundation::GENERIC_WRITE,Storage::FileSystem::{FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH}};
   create_current_user_private_child(p,GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
  }
  // Exact private Direct preflight snapshot children, never an original DB.
  // Preserve the old exclusive read/write/DELETE no-follow CREATE_NEW rights.
  // This one dedicated local enrollment DB is CREATE_NEW only. Keep a
  // no-delete handle while SQLite opens the same private ordinary leaf.
  // Durable reserved intent blocks ordinary Direct even when DB creation or
  // settlement is interrupted. Never adopt or replace an existing marker.
  pub fn create_direct_s3_enrollment_intent(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH};
   if p.file_name().and_then(|s|s.to_str())!=Some("direct-s3-catalog-enrollment-v1.intent"){
    return Err(std::io::Error::other("Direct S3 enrollment intent refused"));
   }
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
  }
  pub fn create_direct_s3_qualification_journal(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH};
   if p.file_name().and_then(|s|s.to_str())!=Some("direct-s3-qualification-v1.intent"){
    return Err(std::io::Error::other("Direct S3 qualification journal leaf refused"));
   }
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
  }
   pub fn create_direct_s3_physical_journal_v2(p:&Path)->std::io::Result<File>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH};
    if p.file_name().and_then(|s|s.to_str())!=Some("ordinary-processor-physical-v2.intent"){
     return Err(std::io::Error::other("Direct S3 physical journal v2 leaf refused"));
    }
    create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
   }
   // Explicit owned Direct Zstd prequalification stage, never a source or
   // remote/catalog/qualification state. Existing leaf is always HOLD.
   pub fn create_direct_processor_zstd_stage_child(p:&Path)->std::io::Result<File>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_FLAG_WRITE_THROUGH,DELETE};
    if p.file_name().and_then(|s|s.to_str())!=Some("ordinary-processor-zstd-primary-v2.bin"){
     return Err(std::io::Error::other("Direct S3 Zstd stage leaf refused"));
    }
    // DELETE is limited to the actual CREATE_NEW private output handle,
    // allowing exact rejected/failed attempt cleanup without by-name delete.
    create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
   }
   pub fn create_direct_processor_catalog_v2_child(p:&Path)->std::io::Result<File>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_SHARE_WRITE};
    if p.file_name().and_then(|s|s.to_str())!=Some("ordinary-processor-catalog-v2.sqlite"){
     return Err(std::io::Error::other("Direct S3 processor catalog v2 leaf refused"));
    }
    create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT)
   }
   pub fn create_direct_s3_p6_v2_retained_child(p:&Path)->std::io::Result<File>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH};
    let invalid=||std::io::Error::other("Direct S3 v2 retained intent role refused");
    let parent=p.parent().ok_or_else(invalid)?;
    let role=parent.file_name().and_then(|s|s.to_str()).ok_or_else(invalid)?;
    let session=parent.parent().and_then(|p|p.file_name()).and_then(|s|s.to_str()).ok_or_else(invalid)?;
    let prefix=match role{"s3-data-pack-journal"=>"session-pack-","s3-data-split-journal"=>"session-split-",_=>return Err(invalid())};
    let repo=session.strip_prefix(prefix).ok_or_else(invalid)?;
    if p.file_name().and_then(|s|s.to_str())!=Some("v2-dispatch-intent.json")
        || repo.len()!=64||!repo.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){
     return Err(invalid());
    }
    create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
   }
   pub fn create_direct_s3_p6_v2_receipt_child(p:&Path)->std::io::Result<File>{
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_WRITE_THROUGH};
    let invalid=||std::io::Error::other("Direct S3 v2 retained receipt role refused");
    let parent=p.parent().ok_or_else(invalid)?;
    let role=parent.file_name().and_then(|s|s.to_str()).ok_or_else(invalid)?;
    let session=parent.parent().and_then(|p|p.file_name()).and_then(|s|s.to_str()).ok_or_else(invalid)?;
    let leaf=p.file_name().and_then(|s|s.to_str()).ok_or_else(invalid)?;
    let prefix=match role{
     "s3-data-pack-journal" if matches!(leaf,"active-pack-body-receipt.json"|"active-manifest-receipt.json"|"active-head-dispatched.marker"|"active-head-receipt.json"|"latest-baseline.json")=>"session-pack-",
     "s3-data-split-journal" if matches!(leaf,"active-split-intent.json"|"active-split-parts-receipt.json"|"active-split-head-receipt.json"|"latest-split-baseline.json")=>"session-split-",
     _=>return Err(invalid())
    };
    let repo=session.strip_prefix(prefix).ok_or_else(invalid)?;
    if repo.len()!=64||!repo.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(invalid());}
    create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH)
   }
  pub fn create_direct_processor_catalog_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_SHARE_WRITE};
   if p.file_name().and_then(|s|s.to_str())!=Some("ordinary-processor-catalog-v1.sqlite"){
    return Err(std::io::Error::other("Direct S3 processor catalog leaf refused"));
   }
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  pub fn create_direct_s3_enrollment_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_SHARE_WRITE};
   if p.file_name().and_then(|s|s.to_str())!=Some("direct-s3-catalog-enrollment-v1.sqlite"){
    return Err(std::io::Error::other("Direct S3 enrollment leaf refused"));
   }
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT)
  }
  pub fn create_direct_index_snapshot_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_GENERIC_WRITE};
   let invalid=||std::io::Error::other("Direct snapshot child qualification failed");
   let parent=p.parent().ok_or_else(invalid)?;
   let stage=parent.parent().ok_or_else(invalid)?;
   let role=parent.file_name().and_then(|s|s.to_str());
   let leaf=p.file_name().and_then(|s|s.to_str());
   let stage_name=stage.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("cloudsync-direct-index-check-"));
   if !p.is_absolute()||!matches!((role,leaf),(Some("base"),Some("direct.db"))|(Some("full"),Some("direct.db"|"direct.db-wal"|"direct.db-journal")))
    ||!stage_name.is_some_and(|id|id.len()==32&&id.bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f')))
    ||stage.parent()!=Some(std::env::temp_dir().canonicalize()?.as_path()){return Err(invalid());}
   // The originating PrivateStage already verifies its recorded directory
   // identities. Keep a separate exact stage lease while the common helper
   // holds/rechecks the qualified child parent and the created file.
   private_dir(stage).map_err(|_|invalid())?;
   let stage_id=identity(stage,true).map_err(|_|invalid())?;
   let stage_lease=crate::model::ordinary_directory_lease(stage).map_err(|_|invalid())?;
   let verify=||->Result<()>{
    ensure!(preview_directory_handle_id(&stage_lease)?==stage_id&&identity(stage,true)?==stage_id,"Direct snapshot stage changed");
    private_dir(stage)
   };
   verify().map_err(|_|invalid())?;
   let file=create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,FILE_FLAG_OPEN_REPARSE_POINT)?;
   verify().map_err(|_|invalid())?;
   Ok(file)
  }
  #[cfg(test)]
  pub(crate) fn create_wps_saved_archive_child(p:&Path)->std::io::Result<File>{
   create_wps_archive_handle(p,0)
  }
  pub fn create_wps_archive_io(p:&Path)->std::io::Result<cloudsync_transfer_io::file::Exclusive>{
   let file=create_wps_archive_handle(p,windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED)?;
   // SAFETY: the file is new, exclusive and opened for overlapped operations.
   unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}
  }
  fn create_wps_archive_handle(p:&Path,flags:u32)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_GENERIC_WRITE};
   // Preserve the existing saved-seed move-stage rights and exclusive share.
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,FILE_FLAG_OPEN_REPARSE_POINT|flags)
  }
  // Fresh Native server and client history use this wrapper. The
  // stage parent is an exact newly-created private history-copy directory;
  // preserve native tempfile access/share/attributes, without DELETE access.
  pub fn create_server_private_history_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_ATTRIBUTE_TEMPORARY};
   let prefix="history-copy-";
   let valid_parent=p.parent().and_then(Path::file_name).and_then(|s|s.to_str()).and_then(|s|s.strip_prefix(prefix)).is_some_and(|id|id.len()==32&&id.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')));
   let valid_leaf=p.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with(prefix)&&s.len()>prefix.len());
   if !valid_parent||!valid_leaf{return Err(std::io::Error::other("server private history stage name refused"));}
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_TEMPORARY)
  }
  pub(crate) fn create_wps_upload_archive_child(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_ATTRIBUTE_TEMPORARY};
   // Match tempfile 3.27 named Windows staging: read/write, sharing all,
   // temporary attribute, and no DELETE access. Qualify owner before bytes.
   create_current_user_private_child(p,FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_TEMPORARY)
  }
  #[cfg(test)]
  #[test]
  fn wps_ordinary_upload_archive_child_owner_acl_temp_and_noclobber()->Result<()>{
   use std::io::{Read,Write};
   use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TEMPORARY;
   let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;
   let parent=root.join("wps-upload-history-v1");create_private(&parent)?;
   // The already qualified explicit-owner history child has the ordinary
   // inherited group/DACL proven by the separate private-child fixture.
   let reference=create_wps_history_child(&parent.join("reference"))?;
   let acl=acl_fingerprint_handle(&reference)?;drop(reference);
   let mut stage=tempfile::Builder::new().make_in(&parent,create_wps_upload_archive_child)?;
   private_file_locked(stage.as_file())?;
   let id=locked_id(stage.as_file())?;
   ensure!(stage.as_file().metadata()?.len()==0&&stage.as_file().metadata()?.file_attributes()&FILE_ATTRIBUTE_TEMPORARY!=0,
    "new archive must be empty and temporary");
   ensure!(acl_fingerprint_handle(stage.as_file())?==acl,"archive inherited security differs");
   let held_path=stage.path().to_owned();
   ensure!(create_wps_upload_archive_child(&held_path).err().is_some_and(|e|e.kind()==std::io::ErrorKind::AlreadyExists),"archive staging collision not refused");
   stage.write_all(b"synthetic archive bytes")?;stage.as_file().sync_all()?;private_file(stage.path())?;
   let dest=parent.join("revision");
   let file=stage.persist_noclobber(&dest).map_err(|e|e.error)?;drop(file);
   let mut published=private_archive_locked(&dest)?;
   let mut bytes=Vec::new();published.read_to_end(&mut bytes)?;
   ensure!(bytes==b"synthetic archive bytes"&&locked_id(&published)?==id&&acl_fingerprint_handle(&published)?==acl,
    "archive publication identity, bytes or ACL changed");
   ensure!(published.metadata()?.file_attributes()&FILE_ATTRIBUTE_TEMPORARY==0,"archive persisted as temporary");
   drop(published);
   // A second candidate must not replace the first published revision.
   let mut next=tempfile::Builder::new().make_in(&parent,create_wps_upload_archive_child)?;
   next.write_all(b"different synthetic bytes")?;next.as_file().sync_all()?;
   ensure!(next.persist_noclobber(&dest).is_err(),"archive no-clobber violated");
   ensure!(fs::read(&dest)?==b"synthetic archive bytes"&&identity(&dest,false)?==id,"occupied archive changed");
   let unqualified=root.join("unqualified");fs::create_dir(&unqualified)?;
   ensure!(private_dir(&unqualified).is_err(),"ordinary parent unexpectedly qualified");
   let leaf=unqualified.join("candidate");
   ensure!(create_wps_upload_archive_child(&leaf).is_err()&&fs::symlink_metadata(&leaf).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unqualified parent created archive");
   Ok(())
  }
   // Observe only the non-owner descriptor of exact newly-created synthetic
   // siblings. Never emit the SIDs, descriptor, or paths.
  #[cfg(any(test,feature="test-fixtures"))] pub fn fixture_private_child_group_dacl(p:&Path)->Result<Vec<u16>>{
    use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    let f=handle(p)?;
    unsafe{
     let(mut group,mut acl,mut sd):(PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut());
     let flags=GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
     let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,flags,null_mut(),&mut group,&mut acl,null_mut(),&mut sd);
     let _d=Local(sd);
     ensure!(err==0&&!sd.is_null()&&!group.is_null()&&!acl.is_null(),"synthetic child descriptor unavailable");
     let mut text=null_mut();let mut len=0;
     ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&mut text,&mut len)!=0&&!text.is_null(),"synthetic child descriptor unavailable");
     let _s=Local(text.cast());
     ensure!(len>0&&len<=65536,"synthetic child descriptor bound");
     Ok(std::slice::from_raw_parts(text,len as usize).to_vec())
    }
   }
  #[cfg(test)]
  #[test]
  fn wps_new_private_child_owner_preserves_inherited_group_dacl_and_refuses_existing()->Result<()>{
   use std::io::Write;
   let t=tempfile::tempdir()?;let root=t.path().canonicalize()?;
   let parent=root.join("private");create_private(&parent)?;
   let ordinary_child=parent.join("ordinary");drop(fs::OpenOptions::new().write(true).create_new(true).open(&ordinary_child)?);
   let expected=fixture_private_child_group_dacl(&ordinary_child)?;
   for (name,create) in [
    ("history",create_wps_history_child as fn(&Path)->std::io::Result<File>),
    ("journal",create_wps_recovery_journal as fn(&Path)->std::io::Result<File>),
    ("archive",create_wps_saved_archive_child as fn(&Path)->std::io::Result<File>),
    ("preview",create_preview_render_child as fn(&Path)->std::io::Result<File>)
   ]{
    let p=parent.join(name);
    let mut file=create(&p)?;private_file_locked(&file)?;assert_eq!(file.metadata()?.len(),0);
    if name=="archive"{
     ensure!(fs::OpenOptions::new().read(true).open(&p).is_err(),"saved archive lost exclusive share");
     ensure!(fs::OpenOptions::new().write(true).open(&p).is_err(),"saved archive lost exclusive write exclusion");
    }
    let id=locked_id(&file)?;file.write_all(b"synthetic owned child")?;file.sync_all()?;drop(file);
    ensure!(fixture_private_child_group_dacl(&p)?==expected,"new child changed inherited group or DACL");
    private_file(&p)?;ensure!(identity(&p,false)?==id,"synthetic child identity changed");
    let refusal=create(&p).err().context("existing child accepted")?;
    ensure!(refusal.kind()==std::io::ErrorKind::AlreadyExists,"existing child refusal was not create-new collision");
    ensure!(fs::read(&p)?==b"synthetic owned child"&&identity(&p,false)?==id&&fixture_private_child_group_dacl(&p)?==expected,"existing child altered");
    private_file(&p)?;
   }
   let unqualified=root.join("unqualified");fs::create_dir(&unqualified)?;
   ensure!(private_dir(&unqualified).is_err(),"ordinary synthetic directory unexpectedly qualified");
   let rejected=unqualified.join("rejected");
   ensure!(create_wps_history_child(&rejected).is_err()&&fs::symlink_metadata(&rejected).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unqualified parent created child");
   ensure!(create_preview_render_child(&rejected).is_err()&&fs::symlink_metadata(&rejected).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"unqualified preview parent created child");
   Ok(())
  }
  // Ordinary native staging is intentionally not a managed/private
  // ACL: the existing parent DACL/group inheritance is preserved. Only
  // fresh create-new paths set the current user as the initial owner,
  // as required by the unchanged ordinary publication fingerprint guard.
  // No existing leaf is opened or changed, no fallback or path cleanup.
  fn create_native_fresh_child(p:&Path,share:u32,flags:u32)->std::io::Result<File>{
   use std::{io,os::windows::io::FromRawHandle};
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_GENERIC_READ,FILE_GENERIC_WRITE}};
   let invalid=||io::Error::other("ordinary server new stage qualification failed");
   let parent=p.parent().filter(|_|p.is_absolute()&&p.file_name().is_some()).ok_or_else(invalid)?;
   // Existing ordinary workspace checks and optional leases remain with the
   // caller; never require a private parent or additional access rights.
   ordinary(parent,true).map_err(|_|invalid())?;
   let owner=sid_string().map_err(|_|invalid())?;
   let descriptor:Vec<u16>=format!("O:{owner}").encode_utf16().chain(Some(0)).collect();
   let file=unsafe{
    let mut sd=null_mut();
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())==0||sd.is_null(){
     return Err(invalid());
    }
    let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,share,&attrs,CREATE_NEW,flags,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error())}
    File::from_raw_handle(h as _)
   };
   // Failure retains the new empty leaf for diagnosis; never delete by name.
   let verified=(||->Result<()>{
    ensure!(file.metadata()?.len()==0,"new ordinary server stage not empty");
    locked_id(&file)?;acl_fingerprint_handle(&file)?;Ok(())
   })();
   verified.map_err(|_|invalid())?;
   Ok(file)
  }
  /// The generated object is already complete. Remove the temporary attribute
  /// on its exact writable handle before dispatching the no-clobber promotion.
  pub fn clear_owned_generated_temp_attribute(file:&File)->Result<()>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TEMPORARY,FILE_ATTRIBUTE_NORMAL,FILE_BASIC_INFO,FileBasicInfo,SetFileInformationByHandle};
   private_file_locked(file)?;
   let old=file.metadata()?.file_attributes();
   if old&FILE_ATTRIBUTE_TEMPORARY!=0{
    let attrs=old&!FILE_ATTRIBUTE_TEMPORARY;
    let info=FILE_BASIC_INFO{CreationTime:0,LastAccessTime:0,LastWriteTime:0,ChangeTime:0,FileAttributes:if attrs==0{FILE_ATTRIBUTE_NORMAL}else{attrs}};
    if unsafe{SetFileInformationByHandle(file.as_raw_handle() as _,FileBasicInfo,(&info as *const FILE_BASIC_INFO).cast(),std::mem::size_of::<FILE_BASIC_INFO>() as u32)}==0{return Err(std::io::Error::last_os_error().into())}
    ensure!(file.metadata()?.file_attributes()&FILE_ATTRIBUTE_TEMPORARY==0,"generated candidate retains temporary attribute");
   }
   Ok(())
  }
  /// Close a generated stage after its TempPath's blind cleanup was disarmed.
  /// A successful no-clobber move leaves an old name that may be occupied by
  /// a different file. Only delete the exact physical object we originally
  /// owned, using a fresh held DELETE-capable handle after the write handle closes.
  pub fn close_owned_generated_temp(stage:tempfile::NamedTempFile){
   let id=locked_id(stage.as_file()).ok();
   let (file,mut path)=stage.into_parts();
   path.disable_cleanup(true);
   drop(file);
   if let Some(id)=id{
    if let Ok(held)=open_move_locked(path.as_ref(),false){
     if locked_id(&held).is_ok_and(|actual|actual==id)&&private_file_locked(&held).is_ok()&&locked_path_matches(&held,path.as_ref()).is_ok(){
      let _=delete_locked(&held);
     }
    }
   }
  }
  pub fn create_owned_staging_file(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_ATTRIBUTE_TEMPORARY};
   let abs=if p.is_absolute(){p.to_path_buf()}else{std::path::absolute(p)?};
   create_native_fresh_child(&abs,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_TEMPORARY)
  }
  // A downloaded stage becomes the visible file by rename. An elevated
  // token's default owner may be Administrators, which would prevent the
  // next replacement from preserving history. Never re-own a resumed file.
  pub fn open_native_download_stage(w:&crate::model::Workspace,p:&Path)->Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_ATTRIBUTE_NORMAL};
   w.verify()?;
   ensure!(p.parent()==Some(w.work.as_path())&&p.file_name().and_then(|s|s.to_str())
    .and_then(|s|s.strip_prefix("download-")).is_some_and(crate::model::valid_hash),"invalid native download stage");
   let share=FILE_SHARE_READ|FILE_SHARE_WRITE;
   let f=match create_native_fresh_child(p,share,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL){
    Ok(f)=>f,
    Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{
     fs::OpenOptions::new().read(true).write(true).share_mode(share).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?
    }
    Err(e)=>return Err(e.into()),
   };
   locked_id(&f)?;locked_path_matches(&f,p)?;acl_fingerprint_handle(&f)?;w.verify()?;
   Ok(f)
  }
  #[cfg(test)]
  #[test]
  fn native_download_stage_owner_resume_and_link_refusal()->Result<()>{
   use std::io::Write;
   let t=tempfile::tempdir()?;let root=t.path().join("root");fs::create_dir(&root)?;
   let w=crate::model::Workspace::open(&root,&t.path().join("state"))?;
   let name=format!("download-{}",crate::model::digest(b"fixture"));
   let p=w.work.join(&name);
   ensure!(open_native_download_stage(&w,&root.join(&name)).is_err()&&!root.join(&name).exists(),"wrong parent accepted");
   let reference=tempfile::tempfile_in(&w.work)?;
   let mut f=open_native_download_stage(&w,&p)?;
   ensure!(fixture_server_owner_matches_user(&f)==Some(true)&&fixture_server_group_dacl(&f)?==fixture_server_group_dacl(&reference)?,"download security differs");
   let id=locked_id(&f)?;f.write_all(b"partial")?;drop(f);
   let resumed=open_native_download_stage(&w,&p)?;
   ensure!(locked_id(&resumed)?==id&&fs::read(&p)?==b"partial","resume lost original bytes or identity");
   drop(resumed);
   let link=w.work.join("neighbor");fs::hard_link(&p,&link)?;
   ensure!(open_native_download_stage(&w,&p).is_err()&&fs::read(&link)?==b"partial","linked stage accepted or modified");
   Ok(())
  }
  // Distinct synthetic long-path witness through the normal canonical
  // Workspace and download-stage entry. No registry/global path-policy change.
  #[cfg(test)]
  #[test]
  #[ignore = "requires an owned Windows NTFS long-path fixture"]
  fn native_download_stage_canonical_long_path_create_and_resume()->Result<()>{
   use std::io::Write;
   let parent=std::env::temp_dir().canonicalize()?;
   ordinary(&parent,true)?;local_ntfs(&parent)?;
   let fixture=tempfile::Builder::new().prefix("cs-long-native-").tempdir_in(&parent)?;
   let base=fixture.path().canonicalize()?;
   ordinary(&base,true)?;local_ntfs(&base)?;
   let dos_units=|p:&Path|->Result<usize>{
    let path=p.as_os_str().to_str().context("long fixture path encoding")?;
    ensure!(path.starts_with(r"\\?\")&&!path.starts_with(r"\\?\UNC\"),"long fixture requires canonical local drive path");
    Ok(p.as_os_str().encode_wide().count()-4)
   };
   ensure!(dos_units(&base)?<=250,"long fixture base already exceeds bounded scope");
   let mut root=base.join("workspace");
   fs::create_dir(&root)?;ordinary(&root,true)?;
   for i in 0..8{
    if dos_units(&root)?>260{break}
    root=root.join(format!("segment-{i}-{}", "a".repeat(39)));
    ensure!(dos_units(&root)?<=330,"long fixture next directory outside bounded scope");
    fs::create_dir(&root)?;ordinary(&root,true)?;
   }
   let root_units=dos_units(&root)?;
   ensure!(root_units>260&&root_units<=330,"long fixture workspace projection outside bounded scope");
   ensure!(root.canonicalize()?==root,"long fixture root not canonical");
   let state=base.join("state");
   let workspace=crate::model::Workspace::open(&root,&state)?;
   workspace.verify()?;
   ensure!(workspace.root==root&&workspace.work.canonicalize()?==workspace.work,"normal Workspace canonical path differs");
   let payload=b"owned canonical long native download stage";
   let name=format!("download-{}",crate::model::digest(payload));
   let target=workspace.work.join(&name);
   let target_units=dos_units(&target)?;
   ensure!(target_units>260&&target_units<=440,"long stage extent outside bounded scope");
   let wrong=workspace.root.join(&name);
   ensure!(open_native_download_stage(&workspace,&wrong).is_err()&&!wrong.exists(),"wrong long parent accepted");
   let reference=tempfile::tempfile_in(&workspace.work)?;
   ensure!(!target.exists(),"fresh long stage already occupied");
   let mut file=open_native_download_stage(&workspace,&target).context("normal canonical long stage create")?;
   let id=locked_id(&file)?;
   let acl=acl_fingerprint_handle(&file)?;
   ensure!(fixture_server_owner_matches_user(&file)==Some(true)&&fixture_server_group_dacl(&file)?==fixture_server_group_dacl(&reference)?,"long stage security differs");
   file.write_all(payload)?;file.sync_all()?;drop(file);
   let resumed=open_native_download_stage(&workspace,&target).context("normal canonical long stage resume")?;
   ensure!(locked_id(&resumed)?==id&&acl_fingerprint_handle(&resumed)?==acl,"long stage resumed identity or ACL differs");
   ensure!(fs::read(&target)?==payload,"long stage actual bytes differ");
   locked_path_matches(&resumed,&target)?;
   workspace.verify()?;
   println!("NATIVE_CANONICAL_LONG_STAGE_PASS root_units={root_units} stage_units={target_units}");
   Ok(())
  }
  pub(crate) fn create_server_upload_stage(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_ATTRIBUTE_NORMAL};
   let valid=p.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("upload-")).is_some_and(crate::model::valid_hash);
   if !valid{return Err(std::io::Error::other("ordinary server upload name refused"));}
   create_native_fresh_child(p,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL)
  }
  // Request-scoped DAV PUT private stage: always protected private DACL
  // regardless of workspace root inheritance so unpublished bytes are never
  // exposed to other principals before durable commit.
  pub(crate) fn create_dav_private_stage(p:&Path)->std::io::Result<File>{
   use std::{io,os::windows::io::FromRawHandle};
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,FILE_GENERIC_READ,FILE_GENERIC_WRITE,FILE_SHARE_READ,FILE_SHARE_WRITE}};
   let invalid=||io::Error::other("DAV private stage qualification failed");
   let valid=p.is_absolute()&&p.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("upload-")).is_some_and(crate::model::valid_hash);
   if !valid{return Err(io::Error::other("DAV private stage name refused"));}
   let parent=p.parent().ok_or_else(invalid)?;
   ordinary(parent,true).map_err(|_|invalid())?;
   let user=sid_string().map_err(|_|invalid())?;
   let sddl:Vec<u16>=format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)").encode_utf16().chain(Some(0)).collect();
   let file=unsafe{
    let mut sd=null_mut();
    if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())==0||sd.is_null(){
     return Err(invalid());
    }
    let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(io::Error::last_os_error())}
    File::from_raw_handle(h as _)
   };
   let verified=(||->Result<()>{
    ensure!(file.metadata()?.len()==0,"DAV private stage not empty");
    private_file_locked(&file)?;locked_path_matches(&file,p)?;Ok(())
   })();
   verified.map_err(|_|invalid())?;
   Ok(file)
  }
  fn sd_to_sddl(sd:*mut c_void,flags:u32)->Result<String>{
   use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
   unsafe{
    ensure!(!sd.is_null(),"security descriptor unavailable");
    let mut text=null_mut();let mut len=0;
    ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&mut text,&mut len)!=0&&!text.is_null(),"cannot encode security descriptor");
    let _free=Local(text.cast());
    ensure!(len>0&&len<=65536,"security descriptor length bound");
    let slice=std::slice::from_raw_parts(text,len as usize);
    let end=slice.iter().position(|&c|c==0).unwrap_or(slice.len());
    Ok(String::from_utf16(&slice[..end])?)
   }
  }
  pub fn security_descriptor_sddl_handle(f:&File)->Result<String>{
   use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
   unsafe{
    let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
    let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);
    let _descriptor=Local(sd);
    ensure!(err==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&!acl.is_null(),"file security descriptor unavailable");
    sd_to_sddl(sd,flags)
   }
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn security_descriptor_sddl(p:&Path)->Result<String>{
   ordinary(p,false)?;
   security_descriptor_sddl_handle(&handle(p)?)
  }
  fn impersonation_token()->Result<Handle>{
   use windows_sys::Win32::Security::{DuplicateToken,SecurityImpersonation,TOKEN_DUPLICATE};
   unsafe{
    let mut proc_token:HANDLE=null_mut();
    ensure!(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE,&mut proc_token)!=0,"cannot open process token");
    let proc_token=Handle(proc_token);
    let mut imp:HANDLE=null_mut();
    ensure!(DuplicateToken(proc_token.0,SecurityImpersonation,&mut imp)!=0,"cannot duplicate process token");
    Ok(Handle(imp))
   }
  }
  fn file_generic_mapping()->windows_sys::Win32::Security::GENERIC_MAPPING{
   use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS,FILE_GENERIC_EXECUTE,FILE_GENERIC_READ,FILE_GENERIC_WRITE};
   windows_sys::Win32::Security::GENERIC_MAPPING{
    GenericRead:FILE_GENERIC_READ,GenericWrite:FILE_GENERIC_WRITE,
    GenericExecute:FILE_GENERIC_EXECUTE,GenericAll:FILE_ALL_ACCESS,
   }
  }
  // Enforce actual OS write permission (both READONLY attribute and DACL) on
  // an existing regular file without modifying bytes or timestamps.
  pub fn verify_existing_file_writable(p:&Path)->std::io::Result<()>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE};
   ordinary(p,false).map_err(|_|std::io::Error::new(std::io::ErrorKind::PermissionDenied,"unsafe existing file"))?;
   let f=fs::OpenOptions::new().write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   let m=f.metadata()?;
   if !m.is_file()||m.file_attributes()&0x400!=0{
    return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,"unsafe existing file handle"));
   }
   Ok(())
  }
  fn check_parent_add_file_sd(parent_sd:*mut c_void,imp_token:HANDLE)->Result<()>{
   use windows_sys::Win32::Security::{AccessCheck,PRIVILEGE_SET};
   use windows_sys::Win32::Storage::FileSystem::FILE_ADD_FILE;
   let mapping=file_generic_mapping();
   let mut priv_set:PRIVILEGE_SET=unsafe{std::mem::zeroed()};
   let mut priv_len=size_of::<PRIVILEGE_SET>() as u32;
   let mut granted=0u32;let mut status=0i32;
   let ok=unsafe{AccessCheck(parent_sd,imp_token,FILE_ADD_FILE,&mapping,&mut priv_set,&mut priv_len,&mut granted,&mut status)};
   ensure!(ok!=0&&status!=0&&(granted&FILE_ADD_FILE)!=0,"parent directory denies file creation");
   Ok(())
  }
  pub fn verify_parent_dir_creatable(parent:&Path)->Result<()>{
   use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
   ordinary(parent,true)?;
   let dir=handle(parent)?;
   let imp=impersonation_token()?;
   unsafe{
    let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
    let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    let err=GetSecurityInfo(dir.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);
    let _descriptor=Local(sd);
    ensure!(err==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&!acl.is_null(),"parent security descriptor unavailable");
    check_parent_add_file_sd(sd,imp.0)
   }
  }
  fn create_exclusive_dav_publish_leaf(p:&Path)->Result<File>{
   use std::os::windows::io::FromRawHandle;
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,DELETE,FILE_ATTRIBUTE_NORMAL,FILE_GENERIC_READ,FILE_GENERIC_WRITE,WRITE_DAC,WRITE_OWNER}};
   ensure!(p.is_absolute()&&p.file_name().and_then(|s|s.to_str()).and_then(|s|s.strip_prefix("publish-")).is_some_and(crate::model::valid_hash),"DAV publish candidate name refused");
   ordinary(p.parent().context("DAV publish parent")?,true)?;
   let user=sid_string()?;
   let sddl:Vec<u16>=format!("O:{user}D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)").encode_utf16().chain(Some(0)).collect();
   let file=unsafe{
    let mut sd=null_mut();
    ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"cannot prepare DAV publish candidate ACL");
    let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    let access=FILE_GENERIC_READ|FILE_GENERIC_WRITE|READ_CONTROL|WRITE_DAC|WRITE_OWNER|DELETE;
    // DAV binds this exclusive handle once to the transfer completion port.
    let flags=FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL|windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED;
    let h=CreateFileW(wide(p).as_ptr(),access,0,&attrs,CREATE_NEW,flags,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(std::io::Error::last_os_error().into());}
    File::from_raw_handle(h as _)
   };
   let _=locked_id(&file)?;locked_path_matches(&file,p)?;
   ensure!(file.metadata()?.len()==0,"DAV publish candidate not empty");
   Ok(file)
  }
  unsafe fn enable_auto_inherit_req_if_inherited(sd:*mut c_void)->Result<()>{
   use windows_sys::Win32::Security::{SetSecurityDescriptorControl,SE_DACL_AUTO_INHERITED,SE_DACL_AUTO_INHERIT_REQ};
   let(mut control,mut revision)=(0u16,0u32);
   ensure!(GetSecurityDescriptorControl(sd,&mut control,&mut revision)!=0,"cannot inspect security descriptor control");
   if control&SE_DACL_AUTO_INHERITED!=0{
    ensure!(SetSecurityDescriptorControl(sd,SE_DACL_AUTO_INHERIT_REQ|SE_DACL_AUTO_INHERITED,SE_DACL_AUTO_INHERIT_REQ|SE_DACL_AUTO_INHERITED)!=0,"cannot preserve auto-inherited DACL control");
   }
   Ok(())
  }
  // Create a fresh publish-<id> candidate whose Owner, Group, Control flags,
  // and DACL match the exact held predecessor file bit-for-bit. Fails closed
  // (removing the newly created empty leaf) if exact preservation fails.
  pub fn create_dav_publish_candidate_for_replace(original:&File,candidate:&Path)->Result<(File,String)>{
   use windows_sys::Win32::Security::{GROUP_SECURITY_INFORMATION,SetKernelObjectSecurity};
   let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
   unsafe{
    let(mut old_owner,mut old_group,mut old_acl,mut old_sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
    let err=GetSecurityInfo(original.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut old_owner,&mut old_group,&mut old_acl,null_mut(),&mut old_sd);
    let _old_desc=Local(old_sd);
    ensure!(err==0&&!old_sd.is_null()&&!old_owner.is_null()&&!old_group.is_null()&&!old_acl.is_null(),"predecessor security descriptor unavailable");
    let expected_sddl=sd_to_sddl(old_sd,flags)?;
    enable_auto_inherit_req_if_inherited(old_sd)?;
    let file=create_exclusive_dav_publish_leaf(candidate)?;
    let applied=(||->Result<()>{
     let(mut cur_owner,mut cur_group,mut cur_sd):(PSID,PSID,*mut c_void)=(null_mut(),null_mut(),null_mut());
     let err=GetSecurityInfo(file.as_raw_handle() as _,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION,&mut cur_owner,&mut cur_group,null_mut(),null_mut(),&mut cur_sd);
     let _cur_desc=Local(cur_sd);
     ensure!(err==0&&!cur_sd.is_null()&&!cur_owner.is_null()&&!cur_group.is_null(),"candidate owner/group unavailable");
     let mut set_flags=DACL_SECURITY_INFORMATION;
     if EqualSid(old_owner,cur_owner)==0{set_flags|=OWNER_SECURITY_INFORMATION;}
     if EqualSid(old_group,cur_group)==0{set_flags|=GROUP_SECURITY_INFORMATION;}
     if SetKernelObjectSecurity(file.as_raw_handle() as _,set_flags,old_sd)==0{
      return Err(std::io::Error::last_os_error()).context("cannot preserve predecessor ACL/owner/group");
     }
     let actual_sddl=security_descriptor_sddl_handle(&file)?;
     ensure!(actual_sddl==expected_sddl,"DAV PUT replacement security descriptor mismatch: actual={actual_sddl} expected={expected_sddl}");
     Ok(())
    })();
    if let Err(err)=applied{
     let _=delete_locked(&file);
     return Err(err);
    }
    Ok((file,expected_sddl))
   }
  }
  // Create a fresh publish-<id> candidate whose Owner is TokenUser and whose
  // Group + auto-inherited DACL match creating a new file directly inside
  // target_parent (never inheriting private work-directory ACLs).
  pub fn create_dav_publish_candidate_for_create(target_parent:&Path,candidate:&Path)->Result<(File,String)>{
   use windows_sys::Win32::Security::{CreatePrivateObjectSecurityEx,DestroyPrivateObjectSecurity,GROUP_SECURITY_INFORMATION,SEF_DACL_AUTO_INHERIT,SetKernelObjectSecurity};
   struct PrivateSd(*mut c_void);
   impl Drop for PrivateSd{fn drop(&mut self){if !self.0.is_null(){unsafe{let _=DestroyPrivateObjectSecurity(&self.0);}}}}
   ordinary(target_parent,true)?;
   let parent_id=identity(target_parent,true)?;
   let parent_lease=wps_replace_directory_lease(target_parent)?;
   let imp=impersonation_token()?;
   let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
   let user=sid_string()?;
   let creator_sddl:Vec<u16>=format!("O:{user}").encode_utf16().chain(Some(0)).collect();
   unsafe{
    let(mut p_owner,mut p_group,mut p_acl,mut parent_sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
    let err=GetSecurityInfo(parent_lease.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut p_owner,&mut p_group,&mut p_acl,null_mut(),&mut parent_sd);
    let _p_desc=Local(parent_sd);
    ensure!(err==0&&!parent_sd.is_null()&&!p_owner.is_null()&&!p_group.is_null()&&!p_acl.is_null(),"target parent security descriptor unavailable");
    check_parent_add_file_sd(parent_sd,imp.0)?;
    let mut creator_sd=null_mut();
    ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(creator_sddl.as_ptr(),SDDL_REVISION_1,&mut creator_sd,null_mut())!=0&&!creator_sd.is_null(),"cannot prepare new DAV creator owner");
    let _c_desc=Local(creator_sd);
    let mapping=file_generic_mapping();
    let mut new_sd=null_mut();
    ensure!(CreatePrivateObjectSecurityEx(parent_sd,creator_sd,&mut new_sd,std::ptr::null(),0,SEF_DACL_AUTO_INHERIT,imp.0,&mapping)!=0&&!new_sd.is_null(),"cannot compute target parent inherited ACL");
    let new_sd=PrivateSd(new_sd);
    // Match NTFS SeAssignSecurityEx: propagate SE_DACL_AUTO_INHERITED to the
    // child only when the target parent itself carries SE_DACL_AUTO_INHERITED.
    let(mut parent_control,mut parent_rev)=(0u16,0u32);
    ensure!(GetSecurityDescriptorControl(parent_sd,&mut parent_control,&mut parent_rev)!=0,"cannot inspect target parent DACL control");
    {
     use windows_sys::Win32::Security::{SetSecurityDescriptorControl,SE_DACL_AUTO_INHERITED,SE_DACL_AUTO_INHERIT_REQ};
     if parent_control&SE_DACL_AUTO_INHERITED==0{
      ensure!(SetSecurityDescriptorControl(new_sd.0,SE_DACL_AUTO_INHERITED|SE_DACL_AUTO_INHERIT_REQ,0)!=0,"cannot align new file DACL control with parent");
     }
    }
    let expected_sddl=sd_to_sddl(new_sd.0,flags)?;
    enable_auto_inherit_req_if_inherited(new_sd.0)?;
    let file=create_exclusive_dav_publish_leaf(candidate)?;
    let applied=(||->Result<()>{
     if SetKernelObjectSecurity(file.as_raw_handle() as _,DACL_SECURITY_INFORMATION,new_sd.0)==0{
      return Err(std::io::Error::last_os_error()).context("cannot apply target parent inherited ACL");
     }
     let actual_sddl=security_descriptor_sddl_handle(&file)?;
     ensure!(actual_sddl==expected_sddl,"DAV PUT new file inherited security descriptor mismatch: actual={actual_sddl} expected={expected_sddl}");
     ensure!(preview_directory_handle_id(&parent_lease)?==parent_id&&identity(target_parent,true)?==parent_id,"target parent identity changed");
     Ok(())
    })();
    if let Err(err)=applied{
     let _=delete_locked(&file);
     return Err(err);
    }
    Ok((file,expected_sddl))
   }
  }
  pub fn create_server_upload_candidate(p:&Path)->std::io::Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_ATTRIBUTE_TEMPORARY};
   let valid=p.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.starts_with("history-copy-")&&s.len()>"history-copy-".len());
   if !valid{return Err(std::io::Error::other("ordinary server candidate name refused"));}
   // Preserve tempfile 3.27 named-file read/write/share/temporary behavior;
   // do not request DELETE access, and do not combine NORMAL with TEMPORARY.
   create_native_fresh_child(p,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,FILE_ATTRIBUTE_TEMPORARY)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_server_owner_matches_user(f:&File)->Option<bool>{
   let user=user_sid().ok()?;
   unsafe{
    let(mut owner,mut sd):(PSID,*mut c_void)=(null_mut(),null_mut());
    let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,&mut owner,null_mut(),null_mut(),null_mut(),&mut sd);
    let _d=Local(sd);
    if err!=0||sd.is_null()||owner.is_null()||IsValidSid(owner)==0{return None;}
    Some(EqualSid(owner,user.sid)!=0)
   }
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_server_group_dacl(f:&File)->Result<Vec<u16>>{
   use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
   use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
   unsafe{
    let(mut group,mut acl,mut sd):(PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut());
    let flags=GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,flags,null_mut(),&mut group,&mut acl,null_mut(),&mut sd);
    let _d=Local(sd);ensure!(err==0&&!sd.is_null()&&!group.is_null()&&!acl.is_null(),"fixture group or DACL unavailable");
    let mut text=null_mut();let mut len=0;
    ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&mut text,&mut len)!=0&&!text.is_null(),"fixture group or DACL unavailable");
    let _s=Local(text.cast());ensure!(len>0&&len<=65536,"fixture group or DACL bound");
    Ok(std::slice::from_raw_parts(text,len as usize).to_vec())
   }
  }
  // Positive server history fixtures need a current-user-owned initial file.
  // Restrict this test-only helper to the fresh TempDir's conventional child;
  // never re-own an existing leaf or weaken the real imported-file guard.
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_create_owned_server_import(t:&tempfile::TempDir,bytes:&[u8])->Result<()>{
   fixture_create_owned_server_import_at(t,"files","item.bin",bytes)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_create_owned_server_expiry_import(t:&tempfile::TempDir,bytes:&[u8])->Result<()>{
   fixture_create_owned_server_import_at(t,"files","recover.bin",bytes)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_create_owned_server_publish_import(t:&tempfile::TempDir,bytes:&[u8])->Result<()>{
   fixture_create_owned_server_import_at(t,"root","item.bin",bytes)
  }
  #[cfg(test)]
  pub(crate) fn fixture_create_owned_model_history_import(t:&tempfile::TempDir,bytes:&[u8])->Result<()>{
   fixture_create_owned_server_import_at(t,"root","sample",bytes)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_create_owned_index_live_import(t:&tempfile::TempDir,bytes:&[u8])->Result<()>{
   fixture_create_owned_server_import_at(t,"files","file",bytes)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_write_owned_file(p:&Path,bytes:&[u8])->Result<()>{
   use std::io::Write;
   use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ,FILE_SHARE_WRITE};
   let abs=if p.is_absolute(){p.to_path_buf()}else{std::path::absolute(p)?};
   let mut f=match create_native_fresh_child(&abs,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL){
    Ok(f)=>f,
    Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>{
     fs::OpenOptions::new().write(true).truncate(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&abs)?
    }
    Err(e)=>return Err(e.into()),
   };
   f.write_all(bytes)?;f.sync_all()?;Ok(())
  }
  #[cfg(test)]
  #[test]
  fn open_move_locked_create_sets_current_user_owner_and_inherits_group_dacl()->Result<()>{
   let t=tempfile::tempdir()?;
   let dir=t.path().canonicalize()?.join("private-move-stage");
   create_private(&dir)?;
   let reference=tempfile::Builder::new().prefix("ref-").tempfile_in(&dir)?;
   let expected_group_dacl=fixture_server_group_dacl(reference.as_file())?;
   let target=dir.join("stage.tmp");
   let f=open_move_locked(&target,true)?;
   ensure!(fixture_server_owner_matches_user(&f)==Some(true),"open_move_locked(true) did not set current user owner");
   ensure!(fixture_server_group_dacl(&f)?==expected_group_dacl,"open_move_locked(true) altered inherited group/DACL");
   let _=acl_fingerprint_handle(&f)?;
   delete_locked(&f)?;drop(f);reference.close()?;
   Ok(())
  }
  // Three exact existing index fixtures create their own source under the
  // verified workspace work directory. No other work leaf is admitted.
  #[cfg(any(test,feature="test-fixtures"))]
  pub fn fixture_create_owned_index_source(t:&tempfile::TempDir,w:&crate::model::Workspace,dest:&Path,bytes:&[u8])->Result<()>{
   ordinary(t.path(),true)?;
   let parent=t.path().canonicalize()?;
   w.verify()?;
   ensure!(w.root==parent.join("files")&&w.state==parent.join("state")&&w.work==w.root.join(crate::model::WORK),"unexpected owned index fixture workspace");
   ordinary(&w.work,true)?;
   ensure!(w.work.canonicalize()?==w.work&&dest.parent()==Some(w.work.as_path()),"unexpected owned index fixture work root");
   let expected1=format!("upload-{}",crate::model::digest(b"ordinary stale observation synthetic"));
   let expected2=format!("upload-{}",crate::model::digest(b"ordinary synthetic publication"));
   ensure!(dest.file_name().and_then(|s|s.to_str()).is_some_and(|name|name=="fixture-source"||name==expected1||name==expected2),"unexpected owned index fixture source");
   fixture_create_owned_file_leaf(&w.work,dest,bytes)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  fn fixture_create_owned_server_import_at(t:&tempfile::TempDir,folder:&str,leaf:&str,bytes:&[u8])->Result<()>{
   ensure!(matches!((folder,leaf),("files","item.bin"|"recover.bin"|"file")|("root","item.bin"|"sample")),"unexpected owned fixture leaf");
   let root=t.path().join(folder);ordinary(t.path(),true)?;ordinary(&root,true)?;
   let root=root.canonicalize()?;
   ensure!(root.parent()==Some(t.path().canonicalize()?.as_path()),"unexpected owned fixture root");
   let dest=root.join(leaf);
   fixture_create_owned_file_leaf(&root,&dest,bytes)
  }
  #[cfg(any(test,feature="test-fixtures"))]
  fn fixture_create_owned_file_leaf(root:&Path,dest:&Path,bytes:&[u8])->Result<()>{
   use std::io::{Read,Seek,SeekFrom,Write};
   use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_ATTRIBUTE_NORMAL};
   ensure!(dest.parent()==Some(root),"fixture import parent differs");
   ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fixture import name unavailable");
   // Compare native group and DACL inheritance with an ordinary owned
   // sibling. Its NamedTempFile is an independent fresh test object.
   let reference=tempfile::Builder::new().prefix("fixture-inherited-acl-").tempfile_in(&root)?;
   let expected=fixture_server_group_dacl(reference.as_file())?;
   let mut file=create_native_fresh_child(&dest,FILE_SHARE_READ|FILE_SHARE_WRITE,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL)?;
   let id=locked_id(&file)?;let acl=acl_fingerprint_handle(&file)?;
   locked_path_matches(&file,&dest)?;
   ensure!(file.metadata()?.len()==0&&fixture_server_group_dacl(&file)?==expected,"fixture initial group or DACL changed");
   file.write_all(bytes)?;file.sync_all()?;file.seek(SeekFrom::Start(0))?;
   let mut readback=Vec::new();file.read_to_end(&mut readback)?;
   ensure!(readback.as_slice()==bytes&&locked_id(&file)?==id&&acl_fingerprint_handle(&file)?==acl&&fixture_server_group_dacl(&file)?==expected,"fixture import changed");
   locked_path_matches(&file,&dest)?;
   drop(file);reference.close()?;Ok(())
  }
  // Create only a new, empty, journal-bound sibling from an already locked
  // and current-user-private source descriptor. No existing ACL is changed.
  // Caller verifies exact owner/group/DACL before writing any content.
  pub fn create_private_replacement_locked(original:&File,p:&Path)->Result<File>{
   create_replacement_handle(original,p,0)
  }
  pub fn create_private_replacement_io(original:&File,p:&Path)->Result<cloudsync_transfer_io::file::Exclusive>{
   let file=create_replacement_handle(original,p,windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED)?;
   // SAFETY: CREATE_NEW returned an exclusive overlapped handle, not bound elsewhere.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }
  fn create_replacement_handle(original:&File,p:&Path,attributes:u32)->Result<File>{
   use std::os::windows::io::FromRawHandle;use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Security::GROUP_SECURITY_INFORMATION,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE}};
   private_acl_handle(original,false)?;ordinary(p.parent().context("private replacement parent")?,true)?;unsafe{let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;let err=GetSecurityInfo(original.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);let _descriptor=Local(sd);ensure!(err==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&!acl.is_null(),"private replacement descriptor unavailable");let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};let handle=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE,0,&attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|attributes,null_mut());if handle==INVALID_HANDLE_VALUE{return Err(std::io::Error::last_os_error().into())}let f=File::from_raw_handle(handle as _);let _=locked_id(&f)?;locked_path_matches(&f,p)?;Ok(f)}
  }
  pub fn private_archive_locked(p:&Path)->Result<File>{private_archive_handle(p,0)}
  pub fn private_archive_io(p:&Path)->Result<cloudsync_transfer_io::file::Exclusive>{
   let file=private_archive_handle(p,windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED)?;
   // SAFETY: the handle was opened exclusively for overlapped reads and has no previous port.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }
  fn private_archive_handle(p:&Path,flags:u32)->Result<File>{ordinary(p,false)?;local_ntfs(p)?;let f=fs::OpenOptions::new().read(true).share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|flags).open(p)?;let _=locked_id(&f)?;locked_path_matches(&f,p)?;private_acl_handle(&f,false)?;Ok(f)}
  pub fn locked_id(f:&File)->Result<String>{unsafe{let mut i:BY_HANDLE_FILE_INFORMATION=std::mem::zeroed();ensure!(GetFileInformationByHandle(f.as_raw_handle() as _,&mut i)!=0&&i.dwFileAttributes&0x410==0&&i.nNumberOfLinks==1,"unsafe linked/changed locked file");Ok(format!("{:08x}:{:08x}{:08x}",i.dwVolumeSerialNumber,i.nFileIndexHigh,i.nFileIndexLow))}}
  /// Full native Windows volume/file identity from the exact ordinary held
  /// file object. Legacy locked_id remains for existing receipt contracts;
  /// do not truncate new durable physical generation bindings to 64 bits.
  /// Callers must additionally verify current path, workspace scope and ACL.
  pub fn full_file_identity_handle(file:&File)->Result<String>{
    crate::model::ordinary_handle_identity(file,false)?;
    Ok(cloudsync_transfer_io::source::full_file_identity_handle(file)?)
  }
  #[cfg(test)]
  #[test]
  fn full_file_identity_native_generation_remains_on_move_but_not_same_bytes_replacement()->Result<()>{
    let dir=tempfile::tempdir()?;let source=dir.path().join("source");let target=dir.path().join("target");
    fs::write(&source,b"same body")?;
    let f=File::open(&source)?;let first=full_file_identity_handle(&f)?;
    assert_eq!(first.len(),49);
    fs::rename(&source,&target)?;
    assert_eq!(full_file_identity_handle(&f)?,first);
    assert_eq!(full_file_identity_handle(&File::open(&target)?)?,first);
    fs::write(&source,b"same body")?;
    assert_ne!(full_file_identity_handle(&File::open(&source)?)?,first);
    Ok(())
  }
  fn dacl_control_handle(f:&File)->Result<u16>{unsafe{let(mut acl,mut sd):(*mut ACL,*mut c_void)=(null_mut(),null_mut());let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,null_mut(),null_mut(),&mut acl,null_mut(),&mut sd);let _descriptor=Local(sd);ensure!(err==0&&!sd.is_null()&&!acl.is_null(),"DACL unavailable");let(mut control,mut revision)=(0u16,0u32);ensure!(GetSecurityDescriptorControl(sd,&mut control,&mut revision)!=0,"DACL control unavailable");Ok(control)}}
  #[inline]
  pub fn acl_is_protected(f:&File)->Result<bool>{Ok(dacl_control_handle(f)?&SE_DACL_PROTECTED!=0)}
  pub fn acl_fingerprint_handle(f:&File)->Result<String>{
   use windows_sys::Win32::Security::{GROUP_SECURITY_INFORMATION};use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
   let user=user_sid()?;unsafe{let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);let _d=Local(sd);ensure!(err==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&!acl.is_null(),"unsupported owner or ACL");if EqualSid(owner,user.sid)==0{anyhow::bail!("unsupported owner or ACL: the file belongs to {}",sid_text(owner)?)}let mut text=null_mut();let mut len=0;ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&mut text,&mut len)!=0&&!text.is_null(),"cannot identify ACL");let _t=Local(text.cast());ensure!(len>0&&len<=65536,"ACL size bound");let text=std::slice::from_raw_parts(text,len as usize);let mut h=blake3::Hasher::new();for c in text{h.update(&c.to_le_bytes());}Ok(h.finalize().to_hex().to_string())
   }
  }
  /// Windows makes the Administrators group the owner of what an elevated
  /// program creates. Before such a file is replaced, an elevated process makes
  /// the running user its owner, so that every later check stays as strict as
  /// for a file of the user. One handle that lets nobody write covers the
  /// identity, the content and the change. The permissions stay the same, and
  /// stopping afterwards leaves an ordinary file of the user.
  /// Everything else is left alone; `acl_fingerprint_handle` refuses it.
  pub fn take_over_from_administrators(p:&Path,bytes:u64,b3:&str,key:&str)->Result<()>{
   use windows_sys::Win32::Security::{CheckTokenMembership,Authorization::SetSecurityInfo};
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_SHARE_READ,FILE_SHARE_DELETE,WRITE_OWNER};
   fn elevated_owner(f:&File)->Result<bool>{unsafe{
    let(mut owner,mut sd):(PSID,*mut c_void)=(null_mut(),null_mut());
    let error=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,&mut owner,null_mut(),null_mut(),null_mut(),&mut sd);
    let _descriptor=Local(sd);ensure!(error==0&&!sd.is_null()&&!owner.is_null(),"file owner unavailable");
    // True only if the group is enabled in this process, not for an
    // administrator whose programs run without elevation.
    let mut member=0;
    Ok(IsWellKnownSid(owner,WinBuiltinAdministratorsSid)!=0&&CheckTokenMembership(null_mut(),owner,&mut member)!=0&&member!=0)
   }}
   fn dacl(f:&File)->Result<Vec<u16>>{unsafe{
    let(mut acl,mut sd):(*mut ACL,*mut c_void)=(null_mut(),null_mut());
    let error=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,null_mut(),null_mut(),&mut acl,null_mut(),&mut sd);
    let _descriptor=Local(sd);ensure!(error==0&&!sd.is_null()&&!acl.is_null(),"file permissions unavailable");
    history_descriptor_text(sd,DACL_SECURITY_INFORMATION)
   }}
   ordinary(p,false)?;
   if !elevated_owner(&handle(p)?)?{return Ok(())}
   let file=fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|WRITE_OWNER).share_mode(FILE_SHARE_READ|FILE_SHARE_DELETE)
    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   let id=locked_id(&file)?;locked_path_matches(&file,p)?;
   ensure!(crate::model::file_key(p,&file.metadata()?)==key&&file.metadata()?.len()==bytes,"the file changed before its replacement");
   let content=crate::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),bytes)?;
   ensure!(content.size==bytes&&content.digest==b3,"the file changed before its replacement");
   if !elevated_owner(&file)?{return Ok(())}
   let(user,before)=(user_sid()?,dacl(&file)?);
   let error=unsafe{SetSecurityInfo(file.as_raw_handle() as _,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION,user.sid,null_mut(),null_mut(),null_mut())};
   ensure!(error==0,"cannot take over a file of the Administrators group: {}",std::io::Error::from_raw_os_error(error as i32));
   ensure!(dacl(&file)?==before&&locked_id(&file)?==id,"taking over a file of the Administrators group changed more than its owner");
   Ok(())
  }
  /// Move-only history transition; persisted before any old-file rename.
  /// Never apply an arbitrary descriptor supplied by the journal.
  #[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
  pub struct HistoryAclTransition {
   pub owner_group:String,pub original_acl:String,pub archive_acl:String,
   pub protected_sddl:Option<String>,
  }
  fn history_descriptor_text(sd:*mut c_void,flags:u32)->Result<Vec<u16>>{
   use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
   unsafe {
    let(mut text,mut len)=(null_mut(),0);
    ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&mut text,&mut len)!=0&&!text.is_null(),"history SDDL unavailable");
    let _free=Local(text.cast());ensure!(len>0&&len<=65536,"history SDDL bound");
    Ok(std::slice::from_raw_parts(text,len as usize).to_vec())
   }
  }
  fn history_descriptor_hash(sd:*mut c_void)->Result<String>{
   use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
   let mut h=blake3::Hasher::new();
   for c in history_descriptor_text(sd,OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION)?{h.update(&c.to_le_bytes());}
   Ok(h.finalize().to_hex().to_string())
  }
  fn history_owner_group(file:&File)->Result<String>{
   use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
   let user=user_sid()?;
   unsafe{
    let(mut owner,mut group,mut sd):(PSID,PSID,*mut c_void)=(null_mut(),null_mut(),null_mut());
    let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION;
    let err=GetSecurityInfo(file.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,null_mut(),null_mut(),&mut sd);
    let _free=Local(sd);
    ensure!(err==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&EqualSid(owner,user.sid)!=0&&IsValidSid(group)!=0,"history owner/group unavailable");
    let text=history_descriptor_text(sd,flags)?;
    Ok(String::from_utf16(text.strip_suffix(&[0]).unwrap_or(&text))?)
   }
  }
  fn history_private_descriptor(owner_group:&str)->Result<(String,Local,String)>{
   let sid=sid_string()?;
   let sddl=format!("{owner_group}D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)");
   let wide:Vec<u16>=sddl.encode_utf16().chain(Some(0)).collect();
   unsafe{
    let mut p=null_mut();
    ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(wide.as_ptr(),SDDL_REVISION_1,&mut p,null_mut())!=0&&!p.is_null(),"history private descriptor unavailable");
    let descriptor=Local(p);
    let hash=history_descriptor_hash(p)?;
    Ok((sddl,descriptor,hash))
   }
  }
  /// Same-parent replacement candidate, protected until all payload bytes
  /// have been independently read back. Only current-user original owner
  /// and exact group/DACL are accepted. No owner/group privilege changes.
  /// The caller's durable journal must already have reserved this name.
  pub fn create_private_final_replacement_stage_io(original:&File,target:&Path,p:&Path,
      expected_old_id:&str,expected_old_acl:&str)->Result<cloudsync_transfer_io::file::Exclusive>{
   use std::os::windows::io::FromRawHandle;
   use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,FILE_FLAG_OVERLAPPED,FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE,WRITE_DAC}};
   ensure!(target.parent()==p.parent()&&target!=p,"private replacement candidate is not a distinct same-parent path");
   ordinary(p.parent().context("private replacement candidate parent missing")?,true)?;
   locked_path_matches(original,target)?;
   ensure!(full_file_identity_handle(original)?==expected_old_id&&acl_fingerprint_handle(original)?==expected_old_acl,
       "replacement original generation or ACL changed");
   let owner_group=history_owner_group(original)?;
   let(_,descriptor,_)=history_private_descriptor(&owner_group)?;
   let file=unsafe{
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:descriptor.0,bInheritHandle:0};
    let h=CreateFileW(wide(p).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE|WRITE_DAC,0,&attrs,CREATE_NEW,
      FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OVERLAPPED,null_mut());
    if h==INVALID_HANDLE_VALUE{return Err(std::io::Error::last_os_error().into())}
    File::from_raw_handle(h as _)
   };
   locked_path_matches(&file,p)?;
   ensure!(history_owner_group(&file)?==owner_group&&file.metadata()?.len()==0,"private candidate owner/group or initial extent differs");
   private_acl_handle(&file,true)?;
   // Safety: fresh CREATE_NEW overlapped handle, never previously associated.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }

  /// Reopen a previously bound, private final-replacement candidate only.
  /// There is no create/truncate fallback. WRITE_DAC is required solely for
  /// the later exact final ACL transition; no original user file is opened.
  #[doc(hidden)] pub fn reopen_private_replacement_stage_io(path:&Path,expected_id:&str,expected_acl:&str)->Result<cloudsync_transfer_io::file::Exclusive>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE,WRITE_DAC,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OVERLAPPED};
   ordinary(path,false)?;
   let file=fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE|WRITE_DAC)
       .share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OVERLAPPED).open(path)?;
   ensure!(full_file_identity_handle(&file)?==expected_id&&acl_fingerprint_handle(&file)?==expected_acl,
       "bound replacement stage identity or ACL differs");
   locked_path_matches(&file,path)?;private_acl_handle(&file,true)?;
   // SAFETY: original newly opened overlapped handle, no prior association.
   Ok(unsafe{cloudsync_transfer_io::file::Exclusive::from_overlapped(file)}?)
  }
  /// Restore ONLY the current held original DACL to the complete, privately
  /// decoded same-generation candidate before no-replace publication. No
  /// SDDL from a journal or a caller is applied. The old source's actual
  /// digest and parent identity must be requalified by the shared owner
  /// immediately before calling this short final fence.
  pub fn finalize_private_replacement_acl(original:&File,target:&Path,candidate:&File,stage:&Path,
      expected_old_id:&str,expected_old_acl:&str,expected_new_id:&str,expected_private_acl:&str)->Result<()>{
   use windows_sys::Win32::Security::{GROUP_SECURITY_INFORMATION,SetKernelObjectSecurity};
   ensure!(target.parent()==stage.parent()&&target!=stage,"replacement final ACL scope differs");
   locked_path_matches(original,target)?;locked_path_matches(candidate,stage)?;
   ensure!(full_file_identity_handle(original)?==expected_old_id&&acl_fingerprint_handle(original)?==expected_old_acl
       &&full_file_identity_handle(candidate)?==expected_new_id&&acl_fingerprint_handle(candidate)?==expected_private_acl,
       "replacement final ACL generation differs");
   private_acl_handle(candidate,true)?;
   let owner_group=history_owner_group(original)?;
   ensure!(history_owner_group(candidate)?==owner_group,"replacement owner/group differs");
   let (_,private,_)=history_private_descriptor(&owner_group)?;
   let result=(||->Result<()>{
    unsafe{
     let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
     let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
     let err=GetSecurityInfo(original.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);
     let _original=Local(sd);
     ensure!(err==0&&!sd.is_null()&&!acl.is_null()&&!owner.is_null()&&!group.is_null(),"held original DACL unavailable");
     // Same native descriptor operation as DAV exact predecessor recovery.
     // NTFS consumes AUTO_INHERIT_REQ on setting an already auto-inherited
     // DACL; copying the ACEs without that request may lose AUTO_INHERITED.
     // The source descriptor is a private readback, not a mutable policy.
     // Apply only DACL_SECURITY_INFORMATION: the held original descriptor
     // supplies its protection/inheritance bits, never recompute the parent.
     enable_auto_inherit_req_if_inherited(sd)?;
     ensure!(SetKernelObjectSecurity(candidate.as_raw_handle() as _,DACL_SECURITY_INFORMATION,sd)!=0,"replacement exact DACL restore failed");
    }
    locked_path_matches(original,target)?;locked_path_matches(candidate,stage)?;
    ensure!(full_file_identity_handle(original)?==expected_old_id,"replacement original native identity changed at DACL readback");
    ensure!(acl_fingerprint_handle(original)?==expected_old_acl,"replacement original ACL changed at DACL readback");
    ensure!(full_file_identity_handle(candidate)?==expected_new_id,"replacement candidate native identity changed at DACL readback");
    if acl_fingerprint_handle(candidate)?!=expected_old_acl{
     // Diagnostic only, on failure; do not disclose ACL SIDs/ACE contents.
     let old_flags=dacl_control_handle(original).ok();
     let new_flags=dacl_control_handle(candidate).ok();
     anyhow::bail!("replacement DACL readback is not the exact original (original control={old_flags:?}, candidate control={new_flags:?})");
    }
    ensure!(history_owner_group(candidate)?==owner_group,"replacement candidate owner/group changed at DACL readback");
    Ok(())
   })();
   if let Err(error)=result{
    // Candidate is still exclusively held and never published. Try to
    // restore its private DACL under the bound native handle only; failure
    // retains an unknown completed candidate and forbids publication/retry.
    unsafe{ensure!(SetKernelObjectSecurity(candidate.as_raw_handle() as _,DACL_SECURITY_INFORMATION|0x80000000,private.0)!=0,
        "replacement DACL restoration uncertain; retain candidate, no publication");}
    ensure!(full_file_identity_handle(candidate)?==expected_new_id&&acl_fingerprint_handle(candidate)?==expected_private_acl
        &&private_acl_handle(candidate,true).is_ok(),"replacement protected rollback unverified; retain candidate");
    return Err(error)
   }
   Ok(())
  }

  #[cfg(test)]
  #[test]
  fn native_private_replacement_candidate_restores_same_target_parent_acl()->Result<()>{
   use std::io::{Read,Write};
   let dir=tempfile::tempdir()?;let root=dir.path().canonicalize()?;
   let target=root.join("original");let stage=root.join("candidate");let retired=root.join("old");
   fs::write(&target,b"old payload")?;
   let old=open_move_locked(&target,false)?;
   let old_id=full_file_identity_handle(&old)?;let old_acl=acl_fingerprint_handle(&old)?;
   let candidate=create_private_final_replacement_stage_io(&old,&target,&stage,&old_id,&old_acl)?;
   let new_id=full_file_identity_handle(&candidate)?;let private=acl_fingerprint_handle(&candidate)?;
   private_acl_handle(&candidate,true)?;
   candidate.writer().write_all(b"new complete payload")?;candidate.sync_all()?;
   let mut bytes=Vec::new();candidate.reader().read_to_end(&mut bytes)?;assert_eq!(bytes,b"new complete payload");
   assert!(finalize_private_replacement_acl(&old,&target,&candidate,&stage,&old_id,&"0".repeat(64),&new_id,&private).is_err());
   assert_eq!(acl_fingerprint_handle(&candidate)?,private);
   finalize_private_replacement_acl(&old,&target,&candidate,&stage,&old_id,&old_acl,&new_id,&private)?;
   assert_eq!(acl_fingerprint_handle(&candidate)?,old_acl);
   rename_locked(&old,&retired)?;rename_locked(&candidate,&target)?;
   locked_path_matches(&candidate,&target)?;
   assert_eq!(full_file_identity_handle(&candidate)?,new_id);
   assert_eq!(acl_fingerprint_handle(&candidate)?,old_acl);
   assert_eq!(full_file_identity_handle(&old)?,old_id);drop(candidate);drop(old);
   assert_eq!(fs::read(&target)?,b"new complete payload");assert_eq!(fs::read(&retired)?,b"old payload");
   Ok(())
  }

  // A nested ordinary file reproduces the WPS local workspace shape.
  // Require a real AUTO_INHERITED descriptor; a test that silently runs
  // only a protected/explicit ACL cannot cover this regression.
  #[cfg(test)]
  #[test]
  fn native_private_replacement_nested_auto_inherited_acl_restores_exact_descriptor()->Result<()>{
   use std::io::{Read,Write};
   use windows_sys::Win32::{
    Security::{Authorization::SetSecurityInfo,INHERITED_ACE,PROTECTED_DACL_SECURITY_INFORMATION,SE_DACL_AUTO_INHERITED},
    Storage::FileSystem::{WRITE_DAC,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE},
   };
   let temp=tempfile::tempdir()?;
   let workspace=temp.path().canonicalize()?.join("workspace");
   let root=workspace.join("Root");
   // Control the inheritable DACL of a newly created fixture parent instead
   // of trusting the hosted runner's ambient TEMP descriptor.
   let user=sid_string()?;
   let sddl:Vec<u16>=format!("O:{user}D:P(A;OICI;FA;;;{user})").encode_utf16().chain(Some(0)).collect();
   unsafe {
    let mut sd=null_mut();
    ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"fixture parent ACL unavailable");
    let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    ensure!(CreateDirectoryW(wide(&workspace).as_ptr(),&attrs)!=0,"fixture parent create failed");
   }
   fs::create_dir(&root)?;
   let target=root.join("original");let stage=root.join("candidate");let old_path=root.join("retained");
   {
    let mut file=fs::OpenOptions::new().write(true).create_new(true).open(&target)?;
    file.write_all(b"owned inherited predecessor")?;
    file.sync_all()?;
   }
   // Normal file creation can inherit ACEs without setting AUTO_INHERITED.
   // Reapply the exact parent DACL to this new owned tree using Windows'
   // standard propagation, never manufacture the AI or inherited flags.
   {
    ordinary(&workspace,true)?;local_ntfs(&workspace)?;
    let parent=fs::OpenOptions::new().access_mode(READ_CONTROL|WRITE_DAC|FILE_READ_ATTRIBUTES)
     .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
     .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(&workspace)?;
    handle_identity(&parent,&workspace,true)?;
    unsafe {
     let(mut acl,mut sd):(*mut ACL,*mut c_void)=(null_mut(),null_mut());
     let err=GetSecurityInfo(parent.as_raw_handle() as _,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,null_mut(),null_mut(),&mut acl,null_mut(),&mut sd);
     let _descriptor=Local(sd);ensure!(err==0&&!sd.is_null()&&!acl.is_null(),"fixture parent DACL unavailable");
     let err=SetSecurityInfo(parent.as_raw_handle() as _,SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,null_mut(),null_mut(),acl,null_mut());
     ensure!(err==0,"fixture parent DACL propagation failed");
    }
   }
   let original=open_move_locked(&target,false)?;
   let old_id=full_file_identity_handle(&original)?;let old_acl=acl_fingerprint_handle(&original)?;
   let expected_sddl=security_descriptor_sddl_handle(&original)?;
   let control=dacl_control_handle(&original)?;
   ensure!(control&SE_DACL_AUTO_INHERITED!=0&&control&SE_DACL_PROTECTED==0,"fixture must positively exercise an unprotected AUTO_INHERITED original DACL");
   let user=user_sid()?;
   unsafe {
    let(mut acl,mut sd):(*mut ACL,*mut c_void)=(null_mut(),null_mut());
    let err=GetSecurityInfo(original.as_raw_handle() as _,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,null_mut(),null_mut(),&mut acl,null_mut(),&mut sd);
    let _descriptor=Local(sd);ensure!(err==0&&!sd.is_null()&&!acl.is_null(),"fixture original DACL unavailable");
    let count=(*acl).AceCount;ensure!(count>0&&count<=64,"fixture original DACL count invalid");
    let mut inherited_user=false;
    for index in 0..count {
     let mut ace=null_mut();ensure!(GetAce(acl,index as u32,&mut ace)!=0&&!ace.is_null(),"fixture ACE unavailable");
     let header=&*(ace as *const ACE_HEADER);
     if header.AceType as u32==ACCESS_ALLOWED_ACE_TYPE&&header.AceFlags as u32&INHERITED_ACE!=0 {
      ensure!(header.AceSize as usize>=size_of::<ACCESS_ALLOWED_ACE>(),"fixture inherited ACE truncated");
      let allowed=&*(ace as *const ACCESS_ALLOWED_ACE);let sid=std::ptr::addr_of!(allowed.SidStart).cast_mut().cast();
      ensure!(IsValidSid(sid)!=0&&GetLengthSid(sid) as usize+std::mem::offset_of!(ACCESS_ALLOWED_ACE,SidStart)<=header.AceSize as usize,"fixture inherited SID invalid");
      inherited_user|=EqualSid(sid,user.sid)!=0;
     }
    }
    ensure!(inherited_user,"fixture must have an actual inherited current-user allow ACE");
   }
   eprintln!("owned original DACL control={control:#06x}; current-user inherited allow ACE verified");
   let candidate=create_private_final_replacement_stage_io(&original,&target,&stage,&old_id,&old_acl)?;
   let new_id=full_file_identity_handle(&candidate)?;let private=acl_fingerprint_handle(&candidate)?;
   ensure!(acl_is_protected(&candidate)?&&private!=old_acl,"candidate must be private during body transfer");
   let body=b"actual synthetic replacement";candidate.writer().write_all(body)?;candidate.sync_all()?;
   let mut observed=Vec::new();candidate.reader().read_to_end(&mut observed)?;
   assert_eq!(blake3::hash(&observed),blake3::hash(body));
   finalize_private_replacement_acl(&original,&target,&candidate,&stage,&old_id,&old_acl,&new_id,&private)?;
   assert_eq!(acl_fingerprint_handle(&candidate)?,old_acl);
   assert_eq!(security_descriptor_sddl_handle(&candidate)?,expected_sddl);
   rename_locked(&original,&old_path)?;rename_locked(&candidate,&target)?;
   assert_eq!(full_file_identity_handle(&candidate)?,new_id);
   assert_eq!(full_file_identity_handle(&original)?,old_id);
   assert_eq!(acl_fingerprint_handle(&candidate)?,old_acl);
   assert_eq!(security_descriptor_sddl_handle(&candidate)?,expected_sddl);
   drop(original);drop(candidate);
   assert_eq!(fs::read(&old_path)?,b"owned inherited predecessor");assert_eq!(fs::read(&target)?,body);
   Ok(())
  }

  pub fn history_acl_plan(f:&File)->Result<HistoryAclTransition>{
   let original_acl=acl_fingerprint_handle(f)?;
   let owner_group=history_owner_group(f)?;
   // An inherited private DACL may acquire different inherited ACEs on move.
   // Only already protected private ACLs need no transition.
   if private_acl_handle(f,true).is_ok(){return Ok(HistoryAclTransition{owner_group,archive_acl:original_acl.clone(),original_acl,protected_sddl:None})}
   let(sddl,_descriptor,archive_acl)=history_private_descriptor(&owner_group)?;
   Ok(HistoryAclTransition{owner_group,original_acl,archive_acl,protected_sddl:Some(sddl)})
  }
  pub fn history_acl_apply(f:&File,plan:&HistoryAclTransition)->Result<()>{
   use windows_sys::Win32::Security::SetKernelObjectSecurity;
   ensure!(history_owner_group(f)?==plan.owner_group,"history owner/group changed");
   let current=acl_fingerprint_handle(f)?;
   if let Some(expected)=&plan.protected_sddl{
    let(sddl,descriptor,hash)=history_private_descriptor(&plan.owner_group)?;
    ensure!(&sddl==expected&&hash==plan.archive_acl,"history descriptor journal mismatch");
    if current!=plan.archive_acl{
     ensure!(current==plan.original_acl,"history original ACL changed");
     // DACL only, never owner/group or other privilege. Protected DACL flag.
     let flags=DACL_SECURITY_INFORMATION|0x80000000;
     unsafe{ensure!(SetKernelObjectSecurity(f.as_raw_handle() as _,flags,descriptor.0)!=0,"history DACL transition unconfirmed");}
    }
   }else{ensure!(plan.original_acl==plan.archive_acl&&current==plan.original_acl,"history unchanged ACL mismatch");}
   history_acl_verify(f,plan)
  }
  pub fn history_acl_verify(f:&File,plan:&HistoryAclTransition)->Result<()>{
   if let Some(expected)=&plan.protected_sddl{let(sddl,_descriptor,hash)=history_private_descriptor(&plan.owner_group)?;ensure!(&sddl==expected&&hash==plan.archive_acl,"history archive descriptor plan changed");}else{ensure!(plan.original_acl==plan.archive_acl,"unchanged private archive descriptor mismatch");}
   ensure!(history_owner_group(f)?==plan.owner_group&&acl_fingerprint_handle(f)?==plan.archive_acl,"history private ACL postcondition changed");
   private_acl_handle(f,true)
  }
  /// No intentional sharing denial on a user file. Caller additionally runs
  /// StableUploadSource admission and verifies exact byte/generation proof.
  pub fn open_history_move_file(p:&Path)->Result<File>{open_history_move_file_in_cloud_root(p,None)}
  pub(crate) fn open_history_move_file_in_cloud_root(p:&Path,cloud_root:Option<&Path>)->Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_GENERIC_READ,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
   ordinary(p,false)?;local_ntfs(p)?;
   let f=fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE|READ_CONTROL|0x00040000)
    .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   locked_id(&f)?;locked_path_matches_in_cloud_root(&f,p,cloud_root)?;Ok(f)
  }
  pub fn acl_fingerprint(p:&Path)->Result<String>{ordinary(p,false)?;acl_fingerprint_handle(&handle(p)?)}
  // Separate ordinary directory observation for WPS held replacement.
  // Do not weaken file-only locked_id or assume ordinary ancestors are
  // current-user private: read their exact ACL, not modify it.
  pub fn wps_replace_directory_attrs(attributes:u32)->bool{attributes&0x410==0x10}
  pub fn wps_replace_directory_lease(p:&Path)->Result<File>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_LIST_DIRECTORY,FILE_SHARE_READ,FILE_SHARE_WRITE};
   ordinary(p,true)?;
   let f=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|READ_CONTROL)
    .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
   ensure!(wps_replace_directory_attrs(f.metadata()?.file_attributes()),"unsafe WPS replacement directory");
   Ok(f)
  }
  pub fn wps_replace_directory_acl(f:&File)->Result<String>{
   wps_replace_directory_acl_inner(f,None)
  }
  pub(crate) fn wps_replace_directory_acl_in_cloud_root(f:&File,root:&Path)->Result<String>{
   wps_replace_directory_acl_inner(f,Some(root))
  }
  fn wps_replace_directory_acl_inner(f:&File,cloud_root:Option<&Path>)->Result<String>{
   use windows_sys::Win32::Security::GROUP_SECURITY_INFORMATION;
   use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
   let attrs=f.metadata()?.file_attributes();
   let ok=wps_replace_directory_attrs(attrs)
    ||(attrs&0x10!=0&&cloud_root.is_some_and(|root|crate::model::has_cloud_filter_tag(f)&&crate::cloud_native::owned_root(root).unwrap_or(false)));
   ensure!(ok,"unsafe WPS replacement directory ACL");
   unsafe{
    let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
    let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    let err=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);
    let _descriptor=Local(sd);
    ensure!(err==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&!acl.is_null()
     &&IsValidSid(owner)!=0&&IsValidSid(group)!=0,"WPS replacement directory ACL unavailable");
    let mut text=null_mut();let mut len=0;
    ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,flags,&mut text,&mut len)!=0&&!text.is_null(),"WPS replacement directory ACL cannot be identified");
    let _text=Local(text.cast());ensure!(len>0&&len<=65536,"WPS replacement directory ACL bound");
    let mut hash=blake3::Hasher::new();for c in std::slice::from_raw_parts(text,len as usize){hash.update(&c.to_le_bytes());}
    Ok(hash.finalize().to_hex().to_string())
   }
  }
   pub fn rename_locked(f:&File,to:&Path)->Result<()>{
    use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileRenameInfo,FILE_RENAME_INFO};
    // Win32 FILE_RENAME_INFO: the counted name excludes a terminator, while
    // FileName is a NUL-terminated UTF-16 string. Satisfy both contracts within
    // the declared input buffer and keep no-replace and postconditions intact.
    let(name,name_bytes,base,buffer_bytes,words)=(||->Result<_>{
     ordinary(to.parent().context("rename parent")?,true)?;
     let name=to.as_os_str().encode_wide().collect::<Vec<_>>();
     ensure!(!name.is_empty()&&name.len()<=32767&&!name.contains(&0),"rename name bound");
     let base=std::mem::offset_of!(FILE_RENAME_INFO,FileName);
     ensure!(std::mem::align_of::<FILE_RENAME_INFO>()<=std::mem::align_of::<usize>()&&base%std::mem::align_of::<u16>()==0,"rename buffer alignment");
     let name_bytes=name.len().checked_mul(size_of::<u16>()).context("rename name overflow")?;
     let bytes=base.checked_add(name_bytes).and_then(|n|n.checked_add(size_of::<u16>())).context("rename buffer overflow")?.max(size_of::<FILE_RENAME_INFO>());
     let words=bytes.checked_add(size_of::<usize>()-1).context("rename allocation overflow")?/size_of::<usize>();
     Ok((name,u32::try_from(name_bytes)?,base,u32::try_from(bytes)?,words))
    })().context(LockedRenameIssue::BeforeCall)?;
    let mut out=vec![0usize;words];
    unsafe{
     let p=out.as_mut_ptr().cast::<FILE_RENAME_INFO>();(*p).Anonymous.ReplaceIfExists=0;(*p).RootDirectory=null_mut();(*p).FileNameLength=name_bytes;
     let dst=(out.as_mut_ptr().cast::<u8>().add(base)).cast::<u16>();std::ptr::copy_nonoverlapping(name.as_ptr(),dst,name.len());dst.add(name.len()).write(0);
     if SetFileInformationByHandle(f.as_raw_handle() as _,FileRenameInfo,p.cast(),buffer_bytes)==0{return Err(anyhow::Error::new(std::io::Error::last_os_error()).context(LockedRenameIssue::SystemCallRejected))}
    }
    locked_path_matches(f,to).context(LockedRenameIssue::PostconditionUnconfirmed)
   }
  /// Native same-volume no-clobber publication relative to the exact parent
  /// directory object, not a re-opened path. Callers own the workspace scope,
  /// journal and final path/ancestor readback. Both handles may share read,
  /// write and delete; this primitive does not lock out other applications.
  pub fn rename_into_verified_directory(f:&File,parent:&File,leaf:&std::ffi::OsStr,
      expected_file_id:&str,expected_file_acl:&str,expected_parent_id:&str,
      expected_parent_acl:Option<&str>)->Result<()>{
    rename_into_verified_directory_inner(f,parent,leaf,expected_file_id,expected_file_acl,expected_parent_id,expected_parent_acl,None)
  }
  pub(crate) fn rename_into_verified_directory_in_cloud_root(f:&File,parent:&File,leaf:&std::ffi::OsStr,
      expected_file_id:&str,expected_file_acl:&str,expected_parent_id:&str,
      expected_parent_acl:Option<&str>,cloud_root:&Path)->Result<()>{
    rename_into_verified_directory_inner(f,parent,leaf,expected_file_id,expected_file_acl,expected_parent_id,expected_parent_acl,Some(cloud_root))
  }
  // The rename has already returned success. Diagnostic detail must not
  // change the original fail-closed result, comparison order, or read count.
  // Read each held-file property lazily once; never print the observed values.
  #[inline]
  fn verify_relative_publication_postcondition(
      read_file_id:impl FnOnce()->Result<String>,read_file_acl:impl FnOnce()->Result<String>,
      post_parent_id:&str,expected_file_id:&str,expected_file_acl:&str,expected_parent_id:&str)->Result<()>{
    ensure!(read_file_id()?==expected_file_id,"relative publication postcondition changed: held file identity");
    ensure!(read_file_acl()?==expected_file_acl,"relative publication postcondition changed: held file ACL");
    ensure!(post_parent_id==expected_parent_id,"relative publication postcondition changed: destination parent identity");
    Ok(())
  }
  #[cfg(test)]
  #[test]
  fn relative_publication_postcondition_fixed_diagnostics_keep_original_lazy_order()->Result<()>{
    use std::cell::Cell;
    use crate::sync_autorepair::{classify_error,ErrorKind};
    let reads=Cell::new(0);
    let check=|id:&str,acl:&str,parent:&str|{
      reads.set(0);
      verify_relative_publication_postcondition(
        ||{reads.set(reads.get()+1);Ok(id.to_owned())},
        ||{reads.set(reads.get()+1);Ok(acl.to_owned())},
        parent,"expected-file","expected-acl","expected-parent")
    };
    for (id,acl,parent,reason,count) in [
      ("foreign-file","foreign-acl","foreign-parent","held file identity",1),
      ("expected-file","foreign-acl","foreign-parent","held file ACL",2),
      ("expected-file","expected-acl","foreign-parent","destination parent identity",2),
    ]{
      let error=check(id,acl,parent).expect_err("changed postcondition must remain a HOLD");
      assert_eq!(error.to_string(),format!("relative publication postcondition changed: {reason}"));
      assert_eq!(classify_error(&error),ErrorKind::HoldUserAction);
      assert_eq!(reads.get(),count);
    }
    check("expected-file","expected-acl","expected-parent")?;
    assert_eq!(reads.get(),2);
    let error=verify_relative_publication_postcondition(
        ||Err(anyhow::anyhow!("synthetic held metadata read error")),
        ||panic!("ACL must not be read after a failed held identity read"),
        "expected-parent","expected-file","expected-acl","expected-parent").unwrap_err();
    assert_eq!(error.to_string(),"synthetic held metadata read error");
    let error=verify_relative_publication_postcondition(
        ||Ok("expected-file".into()),||Err(anyhow::anyhow!("synthetic ACL read error")),
        "foreign-parent","expected-file","expected-acl","expected-parent").unwrap_err();
    assert_eq!(error.to_string(),"synthetic ACL read error");
    Ok(())
  }
  fn rename_into_verified_directory_inner(f:&File,parent:&File,leaf:&std::ffi::OsStr,
      expected_file_id:&str,expected_file_acl:&str,expected_parent_id:&str,
      expected_parent_acl:Option<&str>,cloud_root:Option<&Path>)->Result<()>{
    use windows_sys::Win32::Storage::FileSystem::FILE_RENAME_INFO;
    let parent_id=match cloud_root{
      Some(root)=>crate::model::directory_handle_identity_in_cloud_root(parent,root)?,
      None=>crate::model::ordinary_handle_identity(parent,true)?,
    };
    ensure!(locked_id(f)?==expected_file_id&&acl_fingerprint_handle(f)?==expected_file_acl&&
      parent_id==expected_parent_id,
      "relative atomic publication generation changed");
    if let Some(acl)=expected_parent_acl{
      let actual=match cloud_root{
        Some(root)=>wps_replace_directory_acl_in_cloud_root(parent,root)?,
        None=>wps_replace_directory_acl(parent)?,
      };
      ensure!(actual==acl,"relative destination parent ACL changed");
    }
    ensure!(expected_file_id.split(':').next()==expected_parent_id.split(':').next(),"relative publication must remain on one native volume");
    let name=leaf.encode_wide().collect::<Vec<_>>();
    ensure!(!name.is_empty()&&name.len()<=255&&!name.contains(&0)&&!name.contains(&(b'/' as u16))&&
      !name.contains(&(b'\\' as u16))&&leaf!=std::ffi::OsStr::new(".")&&leaf!=std::ffi::OsStr::new(".."),
      "relative atomic publication leaf invalid");
    // RootDirectory is not accepted by Win32 SetFileInformationByHandle
    // (WVM NTFS returned ERROR_INVALID_PARAMETER). Native class 10 does
    // accept the verified handle, and real occupied-name tests return
    // STATUS_OBJECT_NAME_COLLISION with source+destination retained.
    #[repr(C)]
    struct IoStatusBlock{status_or_pointer:usize,information:usize}
    #[link(name="ntdll")]
    unsafe extern "system"{
      fn NtSetInformationFile(file:*mut std::ffi::c_void,io:*mut IoStatusBlock,
        information:*mut std::ffi::c_void,length:u32,class:u32)->i32;
      fn RtlNtStatusToDosError(status:i32)->u32;
    }
    const FILE_RENAME_INFORMATION_CLASS:u32=10;
    let base=std::mem::offset_of!(FILE_RENAME_INFO,FileName);
    let name_bytes=name.len().checked_mul(size_of::<u16>()).context("relative rename name overflow")?;
    let bytes=base.checked_add(name_bytes).and_then(|n|n.checked_add(size_of::<u16>()))
      .context("relative rename allocation overflow")?.max(size_of::<FILE_RENAME_INFO>());
    ensure!(std::mem::align_of::<FILE_RENAME_INFO>()<=std::mem::align_of::<usize>()&&base%std::mem::align_of::<u16>()==0,
      "relative rename allocation alignment");
    let mut data=vec![0usize;bytes.div_ceil(size_of::<usize>())];
    unsafe{
      let request=data.as_mut_ptr().cast::<FILE_RENAME_INFO>();
      (*request).Anonymous.ReplaceIfExists=0;
      (*request).RootDirectory=parent.as_raw_handle() as _;
      (*request).FileNameLength=u32::try_from(name_bytes)?;
      let dst=data.as_mut_ptr().cast::<u8>().add(base).cast::<u16>();
      std::ptr::copy_nonoverlapping(name.as_ptr(),dst,name.len());dst.add(name.len()).write(0);
      let mut io=IoStatusBlock{status_or_pointer:0,information:0};
      let status=NtSetInformationFile(f.as_raw_handle(),&mut io,request.cast(),u32::try_from(bytes)?,FILE_RENAME_INFORMATION_CLASS);
      if status!=0{return Err(anyhow::Error::new(std::io::Error::from_raw_os_error(RtlNtStatusToDosError(status) as i32)).context(LockedRenameIssue::SystemCallRejected))}
    }
    let post_parent_id=match cloud_root{
      Some(root)=>crate::model::directory_handle_identity_in_cloud_root(parent,root)?,
      None=>crate::model::ordinary_handle_identity(parent,true)?,
    };
    verify_relative_publication_postcondition(||locked_id(f),||acl_fingerprint_handle(f),
      &post_parent_id,expected_file_id,expected_file_acl,expected_parent_id)?;
    if let Some(acl)=expected_parent_acl{
      let actual=match cloud_root{
        Some(root)=>wps_replace_directory_acl_in_cloud_root(parent,root)?,
        None=>wps_replace_directory_acl(parent)?,
      };
      ensure!(actual==acl,"relative destination parent ACL changed after move");
    }
    Ok(())
  }
  #[cfg(test)]
  #[test]
  fn relative_publication_exact_parent_no_clobber_and_reader_continuity()->Result<()>{
    use std::io::Read;
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_LIST_DIRECTORY};
    let t=tempfile::tempdir()?;
    let root=t.path().canonicalize()?;
    let src=root.join("source");let dest=root.join("destination");
    create_private(&src)?;create_private(&dest)?;
    let original=src.join("stage");let occupied=dest.join("occupied");let final_path=dest.join("published");
    fixture_write_owned_file(&original,b"relative native source")?;
    fixture_write_owned_file(&occupied,b"unchanged neighbor")?;
    let flags=FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE;
    let mut reader=fs::OpenOptions::new().read(true).share_mode(flags).open(&original)?;
    let move_handle=fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE).share_mode(flags)
      .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&original)?;
    let parent=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY|READ_CONTROL)
      .share_mode(flags).custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(&dest)?;
    let id=locked_id(&move_handle)?;let acl=acl_fingerprint_handle(&move_handle)?;
    let parent_id=crate::model::ordinary_handle_identity(&parent,true)?;
    let parent_acl=wps_replace_directory_acl(&parent)?;
    assert!(rename_into_verified_directory(&move_handle,&parent,std::ffi::OsStr::new("occupied"),&id,&acl,&parent_id,Some(&parent_acl)).is_err());
    locked_path_matches(&move_handle,&original)?;
    assert_eq!(fs::read(&occupied)?,b"unchanged neighbor");
    rename_into_verified_directory(&move_handle,&parent,std::ffi::OsStr::new("published"),&id,&acl,&parent_id,Some(&parent_acl))?;
    locked_path_matches(&move_handle,&final_path)?;
    assert_eq!(locked_id(&move_handle)?,id);assert_eq!(acl_fingerprint_handle(&move_handle)?,acl);
    let mut still_readable=Vec::new();reader.read_to_end(&mut still_readable)?;
    assert_eq!(still_readable,b"relative native source");
    assert!(!original.exists());assert_eq!(fs::read(final_path)?,still_readable);
    Ok(())
  }
   #[cfg(test)]
   mod locked_rename_exact_tests{
    use super::*;
    #[test]
    fn generated_temp_cleanup_never_deletes_reoccupied_old_name()->Result<()>{
     let fixture=tempfile::tempdir()?;let root=fixture.path().canonicalize()?.join("private");create_private(&root)?;
     let old=root.join("stage");let final_path=root.join("final");
     let file=create_owned_staging_file(&old)?;
     let mut stage=tempfile::NamedTempFile::from_parts(file,tempfile::TempPath::try_from_path(old.clone())?);
     std::io::Write::write_all(stage.as_file_mut(),b"owned generated wire")?;stage.as_file().sync_all()?;
     let original=locked_id(stage.as_file())?;stage.disable_cleanup(true);clear_owned_generated_temp_attribute(stage.as_file())?;
     move_no_replace(&old,&final_path)?;
     let mut other=create_owned_staging_file(&old)?;std::io::Write::write_all(&mut other,b"unrelated sentinel")?;other.sync_all()?;
     let id=locked_id(&other)?;assert_ne!(id,original);drop(other);
     close_owned_generated_temp(stage);
     assert_eq!(fs::read(&old)?,b"unrelated sentinel");assert_eq!(identity(&old,false)?,id);
     assert_eq!(fs::read(&final_path)?,b"owned generated wire");assert_eq!(identity(&final_path,false)?,original);
     Ok(())
    }

    #[test]
    fn locked_rename_exact_odd_even_leaf_no_clobber_and_identity()->Result<()>{
     let tmp=tempfile::tempdir()?;let parent=tmp.path().canonicalize()?;
     let from=parent.join("source-fixture.tmp");let occupied=parent.join("occupied-fixture.tmp");
     fixture_write_owned_file(&from,b"synthetic old retained bytes")?;fixture_write_owned_file(&occupied,b"synthetic no-clobber sentinel")?;
     let f=open_move_locked(&from,false)?;let id=locked_id(&f)?;let acl=acl_fingerprint_handle(&f)?;
     let names=[format!("{}.tmp","a".repeat(89)),format!("{}.tmp","b".repeat(94))];
     let mut current=from;
     for leaf in names{
      let to=parent.join(leaf);ensure!(!to.exists(),"fixture destination occupied");rename_locked(&f,&to)?;
      locked_path_matches(&f,&to)?;assert_eq!(locked_id(&f)?,id);assert_eq!(acl_fingerprint_handle(&f)?,acl);
      let entries=fs::read_dir(&parent)?.map(|e|e.map(|v|v.path())).collect::<std::io::Result<Vec<_>>>()?;
      assert_eq!(entries.len(),2);assert!(entries.contains(&to)&&entries.contains(&occupied)&&!entries.contains(&current));current=to;
     }
     let err=rename_locked(&f,&occupied).err().context("occupied destination unexpectedly replaced")?;
     assert_eq!(err.downcast_ref::<LockedRenameIssue>(),Some(&LockedRenameIssue::SystemCallRejected));
     locked_path_matches(&f,&current)?;assert_eq!(locked_id(&f)?,id);assert_eq!(acl_fingerprint_handle(&f)?,acl);drop(f);
     assert_eq!(fs::read(&current)?,b"synthetic old retained bytes");assert_eq!(fs::read(&occupied)?,b"synthetic no-clobber sentinel");
     Ok(())
    }
   }
  pub fn delete_locked(f:&File)->Result<()>{use windows_sys::Win32::Storage::FileSystem::{SetFileInformationByHandle,FileDispositionInfo,FILE_DISPOSITION_INFO};let info=FILE_DISPOSITION_INFO{DeleteFile:1};unsafe{if SetFileInformationByHandle(f.as_raw_handle() as _,FileDispositionInfo,(&info as *const FILE_DISPOSITION_INFO).cast(),size_of::<FILE_DISPOSITION_INFO>() as u32)==0{return Err(std::io::Error::last_os_error().into())}}Ok(())}
  #[cfg(any(test,feature="test-fixtures"))] pub fn fixture_inherited_workspace(p:&Path)->Result<()>{
   let parent=p.parent().context("fixture parent")?;ordinary(parent,true)?;local_ntfs(parent)?;ensure!(!p.exists(),"fixture path occupied");let user=sid_string()?;let sddl=format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;S-1-5-21-123456789-987654321-123456789-98765)");let w:Vec<u16>=sddl.encode_utf16().chain(Some(0)).collect();unsafe{let mut sd=null_mut();ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"fixture ACL");let _d=Local(sd);let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};ensure!(CreateDirectoryW(wide(p).as_ptr(),&attrs)!=0,"fixture create")};Ok(())
  }
  pub fn create_private(p:&Path)->Result<()>{
   ordinary(p.parent().context("new root parent")?,true)?;create_private_child(p)
  }
  /// The same directly in a workspace. With Files On-Demand its root is a
  /// reparse point; only a sync root registered by CloudSync is accepted.
  pub fn create_private_in_workspace(p:&Path)->Result<()>{
   crate::model::workspace_root_full_identity(p.parent().context("workspace root")?)?;create_private_child(p)
  }
  fn create_private_child(p:&Path)->Result<()>{
   ensure!(!p.exists(),"managed path already exists");local_ntfs(p.parent().context("new root parent")?)?;
   let user=sid_string()?;let sddl=format!("O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");let sddl:Vec<u16>=sddl.encode_utf16().chain(Some(0)).collect();
   unsafe{let mut sd=null_mut();ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"cannot prepare private directory ACL");let _descriptor=Local(sd);
    let attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:sd,bInheritHandle:0};
    if CreateDirectoryW(wide(p).as_ptr(),&attrs)==0{return Err(std::io::Error::last_os_error().into())}
   }private_dir(p)
  }
 }
 #[cfg(windows)]pub use platform::*;
 #[cfg(not(windows))]mod platform{
  use super::*;
  pub fn ordinary(_:&Path,_:bool)->Result<fs::Metadata>{anyhow::bail!("managed-local initial mode currently requires verified Windows NTFS")}
  pub fn open_regular_read(_:&Path)->Result<File>{anyhow::bail!("managed-local filesystem not verified")}
  pub fn identity(_:&Path,_:bool)->Result<String>{anyhow::bail!("managed-local filesystem not verified")}
  pub fn local_ntfs(_:&Path)->Result<()>{anyhow::bail!("managed-local filesystem not verified")}
  pub fn private_dir(_:&Path)->Result<()>{anyhow::bail!("managed-local filesystem not verified")}
  pub fn create_private(_:&Path)->Result<()>{anyhow::bail!("managed-local filesystem not verified")}
 }
 #[cfg(not(windows))]pub use platform::*;
 pub fn new_path(path:&Path)->Result<PathBuf>{let parent=path.parent().context("managed path parent required")?;ordinary(parent,true)?;let leaf=path.file_name().context("managed path name required")?;let p=parent.canonicalize()?.join(leaf);ensure!(fs::symlink_metadata(&p).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"managed path already exists or inaccessible");local_ntfs(parent)?;Ok(p)}
 pub fn existing_dir(path:&Path)->Result<PathBuf>{ordinary(path,true)?;let path=path.canonicalize()?;local_ntfs(&path)?;Ok(path)}
#[cfg(all(test,windows))]#[test]fn plain_new_files_belong_to_the_user()->Result<()>{
 use std::os::windows::fs::OpenOptionsExt;
 // Hosted runners are elevated: there the default owner is Administrators.
 own_created_objects()?;
 let dir=tempfile::tempdir()?;let path=dir.path().join("plain");fs::write(&path,b"x")?;
 for p in [dir.path(),path.as_path()]{
  let held=fs::OpenOptions::new().read(true).custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS).open(p)?;
  assert_eq!(fixture_server_owner_matches_user(&held),Some(true),"{}",p.display());
 }
 Ok(())
}
#[cfg(all(test,windows))]#[test]fn managed_private_ntfs_root_real(){let mut b=[0u8;8];getrandom::fill(&mut b).unwrap();let r=std::env::temp_dir().join(format!("dot-cs-security-fixture-{}-{:x}",std::process::id(),u64::from_le_bytes(b)));fs::create_dir(&r).unwrap();let p=r.join("private");local_ntfs(&r).unwrap();create_private(&p).unwrap();private_dir(&p).unwrap();assert!(!identity(&p,true).unwrap().is_empty());assert!(create_private(&p).is_err());let ordinary=r.join("ordinary");fs::create_dir(&ordinary).unwrap();assert!(private_dir(&ordinary).is_err());println!("MANAGED_PRIVATE_NTFS_PASS root={}",r.display());}
