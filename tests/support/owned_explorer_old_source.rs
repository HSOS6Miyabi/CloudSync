//! Windows Debug-only owned Explorer diagnostic fixture. No product API,
//! no existing owner changes, no user path. Only direct synthetic leaves.
use anyhow::{ensure,Result};
use std::{ffi::c_void,fs::{self,File,OpenOptions},io::{Read,Seek,SeekFrom,Write},path::{Path,PathBuf},ptr::null_mut};
use std::os::windows::{ffi::OsStrExt,fs::{MetadataExt,OpenOptionsExt},io::{AsRawHandle,FromRawHandle}};
use windows_sys::Win32::{
    Foundation::{CloseHandle,LocalFree,HANDLE,INVALID_HANDLE_VALUE},
    Security::{GetTokenInformation,TokenUser,TOKEN_USER,TOKEN_QUERY,PSID,IsValidSid,EqualSid,ACL,SECURITY_ATTRIBUTES,OWNER_SECURITY_INFORMATION,GROUP_SECURITY_INFORMATION,DACL_SECURITY_INFORMATION},
    Security::Authorization::{ConvertSidToStringSidW,ConvertStringSecurityDescriptorToSecurityDescriptorW,ConvertSecurityDescriptorToStringSecurityDescriptorW,GetSecurityInfo,SDDL_REVISION_1,SE_FILE_OBJECT},
    Storage::FileSystem::{CreateFileW,CREATE_NEW,FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE,FILE_FLAG_DELETE_ON_CLOSE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_BACKUP_SEMANTICS,FILE_ATTRIBUTE_NORMAL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_READ_ATTRIBUTES,FILE_LIST_DIRECTORY,GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION,GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO,GetVolumePathNameW,GetVolumeInformationW,GetDriveTypeW},
    System::Threading::{GetCurrentProcess,OpenProcessToken},
};
const NON_ORDINARY:u32=0x400|0x1000|0x40000|0x400000;
struct Token(HANDLE);
impl Drop for Token{fn drop(&mut self){unsafe{CloseHandle(self.0)};}}
struct Local(*mut c_void);
impl Drop for Local{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0)};}}}
struct User{_bytes:Vec<usize>,sid:PSID}
fn current_user()->Result<User>{unsafe{
    let mut token=null_mut();ensure!(OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)!=0,"fixture token query failed");let token=Token(token);
    let mut n=0;GetTokenInformation(token.0,TokenUser,null_mut(),0,&mut n);ensure!(n>0&&n<=65536,"fixture token length unavailable");
    let mut bytes=vec![0usize;(n as usize+size_of::<usize>()-1)/size_of::<usize>()];
    ensure!(GetTokenInformation(token.0,TokenUser,bytes.as_mut_ptr().cast(),n,&mut n)!=0,"fixture token user unavailable");
    let sid=(*(bytes.as_ptr() as *const TOKEN_USER)).User.Sid;
    ensure!(!sid.is_null()&&IsValidSid(sid)!=0,"fixture token SID unavailable");Ok(User{_bytes:bytes,sid})
}}
fn wide(path:&Path)->Vec<u16>{path.as_os_str().encode_wide().chain(Some(0)).collect()}
fn owner_descriptor(user:&User)->Result<Local>{unsafe{
    let mut p=null_mut();ensure!(ConvertSidToStringSidW(user.sid,&mut p)!=0&&!p.is_null(),"fixture SID conversion failed");let _free=Local(p.cast());
    let mut n=0;while n<512&&*p.add(n)!=0{n+=1;}ensure!(n<512,"fixture SID length unavailable");
    let sid=String::from_utf16(std::slice::from_raw_parts(p,n))?;
    ensure!(sid.starts_with("S-")&&sid.bytes().all(|b|b.is_ascii_digit()||b==b'S'||b==b'-'),"fixture SID format invalid");
    let text:Vec<u16>=format!("O:{sid}").encode_utf16().chain(Some(0)).collect();
    let mut sd=null_mut();ensure!(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(),SDDL_REVISION_1,&mut sd,null_mut())!=0&&!sd.is_null(),"fixture owner descriptor failed");
    Ok(Local(sd))
}}
#[derive(Clone,Copy,PartialEq,Eq)]
struct Id{volume:u64,file:[u8;16]}
fn identity(f:&File,directory:bool)->Result<Id>{unsafe{
    let mut legacy:BY_HANDLE_FILE_INFORMATION=std::mem::zeroed();
    ensure!(GetFileInformationByHandle(f.as_raw_handle() as _,&mut legacy)!=0&&legacy.dwFileAttributes&NON_ORDINARY==0&&
        ((legacy.dwFileAttributes&0x10)!=0)==directory&&(directory||legacy.nNumberOfLinks==1),"fixture ordinary identity unavailable");
    let mut id:FILE_ID_INFO=std::mem::zeroed();ensure!(GetFileInformationByHandleEx(f.as_raw_handle() as _,FileIdInfo,(&mut id as *mut FILE_ID_INFO).cast(),size_of::<FILE_ID_INFO>() as u32)!=0&&id.VolumeSerialNumber!=0&&id.FileId.Identifier!=[0;16],"fixture full identity unavailable");
    Ok(Id{volume:id.VolumeSerialNumber,file:id.FileId.Identifier})
}}
fn acl(f:&File,user:&User)->Result<(bool,Vec<u16>)>{unsafe{
    let(mut owner,mut group,mut acl,mut sd):(PSID,PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut(),null_mut());
    let flags=OWNER_SECURITY_INFORMATION|GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION;
    let error=GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,flags,&mut owner,&mut group,&mut acl,null_mut(),&mut sd);let _free=Local(sd);
    ensure!(error==0&&!sd.is_null()&&!owner.is_null()&&!group.is_null()&&!acl.is_null()&&IsValidSid(owner)!=0&&IsValidSid(group)!=0,"fixture owner/group/DACL unavailable");
    let(mut text,mut len)=(null_mut(),0u32);
    ensure!(ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,SDDL_REVISION_1,GROUP_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&mut text,&mut len)!=0&&!text.is_null(),"fixture group/DACL unavailable");
    let _text=Local(text.cast());ensure!(len>0&&len<=65536,"fixture group/DACL length unavailable");
    Ok((EqualSid(owner,user.sid)!=0,std::slice::from_raw_parts(text,len as usize).to_vec()))
}}
fn directory(path:&Path)->Result<File>{
    let f=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_LIST_DIRECTORY).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    identity(&f,true)?;Ok(f)
}
fn local_ntfs(root:&Path)->Result<()>{unsafe{
    let mut volume=[0u16;32768];let mut kind=[0u16;16];
    ensure!(GetVolumePathNameW(wide(root).as_ptr(),volume.as_mut_ptr(),volume.len() as u32)!=0&&GetDriveTypeW(volume.as_ptr())==3,"fixture fixed volume unavailable");
    ensure!(GetVolumeInformationW(volume.as_ptr(),null_mut(),0,null_mut(),null_mut(),null_mut(),kind.as_mut_ptr(),kind.len() as u32)!=0,"fixture filesystem unavailable");
    let n=kind.iter().position(|&x|x==0).ok_or_else(||anyhow::anyhow!("fixture filesystem type unavailable"))?;
    ensure!(String::from_utf16(&kind[..n])?.eq_ignore_ascii_case("NTFS"),"fixture requires NTFS");Ok(())
}}
pub(super) struct SourceRoot{root:PathBuf,parent:PathBuf,id:Id,parent_id:Id}
impl SourceRoot{
    pub(super) fn new(temp:&tempfile::TempDir,root:&Path)->Result<Self>{
        ensure!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()==Ok("1"),"fixture not opted in");
        let parent=temp.path().canonicalize()?;let root=root.canonicalize()?;
        ensure!(parent.join("server")==root,"fixture server root mismatch");
        // Never follow a reparse ancestor; original path must also match the
        // ordinary exact TempDir child under the current private fixture.
        for p in temp.path().ancestors().chain(root.ancestors()){
            let m=fs::symlink_metadata(p)?;ensure!(m.is_dir()&&!m.file_type().is_symlink()&&m.file_attributes()&NON_ORDINARY==0,"fixture ancestor not ordinary");
        }
        local_ntfs(&root)?;
        let parent_id=identity(&directory(&parent)?,true)?;let id=identity(&directory(&root)?,true)?;
        ensure!(id.volume==parent_id.volume,"fixture root volume changed");Ok(Self{root,parent,id,parent_id})
    }
    fn lease(&self)->Result<(File,File)>{
        let parent=directory(&self.parent)?;let root=directory(&self.root)?;
        ensure!(identity(&parent,true)?==self.parent_id&&identity(&root,true)?==self.id,"fixture root identity changed");Ok((parent,root))
    }
    fn path(&self,name:&str)->Result<PathBuf>{
        ensure!(matches!(name,"remote.txt"|"online.bin"|"unchanged.bin"),"fixture leaf not allowed");
        Ok(self.root.join(name))
    }
    pub(super) fn create(&self,name:&str,bytes:&[u8])->Result<SourceFile>{
        let (_parent,_root)=self.lease()?;let path=self.path(name)?;let user=current_user()?;
        // Compare the inherited group/DACL with a new ordinary default-owner
        // reference in the same parent. Delete-on-close is only for this exact
        // CREATE_NEW empty reference; never change its owner or delete by path.
        let reference=self.root.join(format!("owned-explorer-owner-reference-{}",cloudsync::model::new_id()));
        let ordinary=OpenOptions::new().read(true).write(true).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_DELETE_ON_CLOSE)
            .create_new(true).open(&reference)?;
        let reference_id=identity(&ordinary,false)?;
        let (default_owner,expected)=acl(&ordinary,&user)?;
        ensure!(ordinary.metadata()?.len()==0,"fixture default reference not empty");
        let descriptor=owner_descriptor(&user)?;
        let mut attrs=SECURITY_ATTRIBUTES{nLength:size_of::<SECURITY_ATTRIBUTES>() as u32,lpSecurityDescriptor:descriptor.0,bInheritHandle:0};
        let mut f=unsafe{
            let h=CreateFileW(wide(&path).as_ptr(),FILE_GENERIC_READ|FILE_GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,&mut attrs,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT|FILE_ATTRIBUTE_NORMAL,null_mut());
            ensure!(h!=INVALID_HANDLE_VALUE,"fixture fresh owner CREATE_NEW failed");
            File::from_raw_handle(h as _)
        };
        let id=identity(&f,false)?;let (owner,inherited)=acl(&f,&user)?;
        ensure!(id!=reference_id&&id.volume==self.id.volume&&owner&&inherited==expected&&f.metadata()?.len()==0,"fixture fresh owner/group/DACL qualification failed");
        ensure!(acl(&ordinary,&user)?==(default_owner,expected.clone())&&identity(&ordinary,false)?==reference_id&&ordinary.metadata()?.len()==0,"fixture default reference changed");
        drop(ordinary);
        ensure!(fs::symlink_metadata(&reference).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fixture default reference cleanup uncertain");
        ensure!(identity(&f,false)?==id&&acl(&f,&user)?==(true,expected.clone()),"fixture owner changed before write");
        f.write_all(bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;
        let mut readback=Vec::new();(&mut f).take(bytes.len() as u64+1).read_to_end(&mut readback)?;
        ensure!(readback==bytes&&identity(&f,false)?==id&&acl(&f,&user)?==(true,expected.clone()),"fixture owned file write verification failed");
        eprintln!("OWN_EXPLORER_OLD_SOURCE default_owner_matches_user={} fresh_owner_matches_user=true same_group_dacl=true",default_owner);
        Ok(SourceFile{id,group_dacl:expected,name:name.into()})
    }
    pub(super) fn edit(&self,seed:&SourceFile,bytes:&[u8])->Result<()>{
        let (_parent,_root)=self.lease()?;let path=self.path(&seed.name)?;let user=current_user()?;
        // Existing synthetic object: open existing without truncation, verify
        // exact held ID and owner before changing only its requested bytes.
        let mut f=OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
        ensure!(identity(&f,false)?==seed.id&&acl(&f,&user)?==(true,seed.group_dacl.clone()),"fixture edit original identity or owner changed");
        f.set_len(0)?;f.write_all(bytes)?;f.sync_all()?;f.seek(SeekFrom::Start(0))?;
        let mut readback=Vec::new();(&mut f).take(bytes.len() as u64+1).read_to_end(&mut readback)?;
        ensure!(readback==bytes&&identity(&f,false)?==seed.id&&acl(&f,&user)?==(true,seed.group_dacl.clone()),"fixture edit identity or bytes changed");
        Ok(())
    }
}
pub(super) struct SourceFile{id:Id,group_dacl:Vec<u16>,name:String}
