//! Non-fatal Explorer decoration for the exclusively owned .cloudsync-work
//! directory. This never creates or adopts a synchronization workspace.
use anyhow::{Result,ensure,bail};
use std::{ffi::OsStr,fs::{self,File,OpenOptions},io::{Read,Seek,SeekFrom,Write},os::windows::{ffi::OsStrExt,fs::OpenOptionsExt,io::AsRawHandle},path::{Path,PathBuf}};
use windows_sys::Win32::{Storage::FileSystem::{
    FILE_ATTRIBUTE_HIDDEN,FILE_ATTRIBUTE_SYSTEM,FILE_ATTRIBUTE_NORMAL,FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_READ_ATTRIBUTES,FILE_WRITE_ATTRIBUTES,
    FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_BASIC_INFO,FileBasicInfo,
    GetFileInformationByHandleEx,SetFileInformationByHandle,
},UI::Shell::{SHChangeNotify,SHCNE_ATTRIBUTES,SHCNE_UPDATEITEM,SHCNF_PATHW,SHCNF_FLUSHNOWAIT}};

const INDEX_ICON_ID:usize=247;
const INDEX_NAME:&str="CloudSync 索引目录 （请勿删除）";
const INI_MARKER:&str="; CloudSync-managed-index-folder-v1";
const MAX_INI:u64=8192;
type Module=*mut core::ffi::c_void;
#[link(name="kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name:*const u16,file:Module,flags:u32)->Module;
    fn FindResourceW(module:Module,name:*const u16,kind:*const u16)->Module;
    fn FreeLibrary(module:Module)->i32;
}


fn shell_path(path:&Path)->Option<String>{
    let s=path.to_str()?;
    if let Some(t)=s.strip_prefix(r"\\?\UNC\"){Some(format!(r"\\{t}"))}
    else if let Some(t)=s.strip_prefix(r"\\?\"){Some(t.to_owned())}
    else{Some(s.to_owned())}
}
fn exact_icon_module(path:&Path)->Option<String>{
    let path=path.canonicalize().ok()?;
    if !path.is_file(){return None}
    let name=shell_path(&path)?;
    // No INI metacharacter injection or ambiguous resource delimiter.
    if name.starts_with(r"\\")||name.contains([',','\r','\n','\0']){return None}
    let wide:Vec<u16>=OsStr::new(&name).encode_wide().chain(Some(0)).collect();
    // Data-file/image mapping only: never execute a candidate module.
    let module=unsafe{LoadLibraryExW(wide.as_ptr(),std::ptr::null_mut(),0x40|0x20)};
    if module.is_null(){return None}
    let has=unsafe{!FindResourceW(module,INDEX_ICON_ID as *const u16,14usize as *const u16).is_null()};
    unsafe{FreeLibrary(module)};
    has.then_some(name)
}
fn installation_candidates()->Vec<PathBuf>{
    // Installed CLI and Desktop normally share a directory. An old
    // companion without group247 is not accepted as the requested icon.
    let sibling=std::env::current_exe().ok().and_then(|p|p.parent().map(|p|p.join("CloudSyncDesktop.exe")));
    let system=std::env::var_os("ProgramFiles").map(|p|PathBuf::from(p).join("CloudSync/CloudSyncDesktop.exe"));
    let user=std::env::var_os("LOCALAPPDATA").map(|p|PathBuf::from(p).join("Programs/CloudSync/CloudSyncDesktop.exe"));
    [sibling,system,user].into_iter().flatten().collect()
}
fn installed_icon_module()->Option<String>{
    installation_candidates().into_iter().find_map(|p|exact_icon_module(&p))
}
fn known_icon_reference(icon:&str)->bool{
    // Accept only a local CloudSyncDesktop path our own generator uses.
    // A known prior path may be temporarily unavailable; never add an
    // arbitrary module as an exception to the strict workspace layout.
    let known=installation_candidates().iter().any(|p|{
        shell_path(p).is_some_and(|path|path.eq_ignore_ascii_case(icon))||
            p.canonicalize().ok().and_then(|p|shell_path(&p)).is_some_and(|path|path.eq_ignore_ascii_case(icon))
    });
    // Do not load/revalidate an older known reference during strict layout
    // checks. The installer can replace or temporarily lock its module.
    // Every new IconResource written by this program was separately
    // qualified against the actual group247 before it was serialized.
    known&&Path::new(icon).file_name().and_then(OsStr::to_str).is_some_and(|s|s.eq_ignore_ascii_case("CloudSyncDesktop.exe"))
}
fn ini_bytes(icon:Option<&str>)->Vec<u8>{
    let mut text=format!("[.ShellClassInfo]\r\nLocalizedResourceName={INDEX_NAME}\r\n");
    if let Some(icon)=icon{text.push_str(&format!("IconResource={icon},-{INDEX_ICON_ID}\r\n"));}
    text.push_str(INI_MARKER);text.push_str("\r\n");
    std::iter::once(0xFEFFu16).chain(text.encode_utf16()).flat_map(u16::to_le_bytes).collect()
}
fn owned_ini(bytes:&[u8])->Option<Option<String>>{
    if !bytes.starts_with(&[0xFF,0xFE])||bytes.len()%2!=0{return None}
    let units=bytes[2..].chunks_exact(2).map(|c|u16::from_le_bytes([c[0],c[1]])).collect::<Vec<_>>();
    let text=String::from_utf16(&units).ok()?;
    let mut lines=text.lines();
    if lines.next()? != "[.ShellClassInfo]"||lines.next()? != format!("LocalizedResourceName={INDEX_NAME}"){return None}
    let next=lines.next()?;
    let icon=if next==INI_MARKER&&lines.next().is_none(){None}
    else{
        let module=next.strip_prefix("IconResource=")?.strip_suffix(",-247")?;
        if module.is_empty()||module.starts_with(r"\\")||module.contains([',','\r','\n','\0'])||!Path::new(module).is_absolute()||
            lines.next()?!=INI_MARKER||lines.next().is_some(){return None}
        Some(module.to_owned())
    };
    // Only the precise generated byte representation is ours, not a
    // similar file containing extra settings or ambiguous newline/encoding.
    (ini_bytes(icon.as_deref())==bytes).then_some(icon)
}
/// Strict draft layout may optionally recognize exactly the generated
/// metadata, never arbitrary desktop.ini. This check is read-only.
pub(crate) fn verify_owned_work_ini(work:&Path)->Result<bool>{
    use std::os::windows::fs::MetadataExt;
    let path=work.join("desktop.ini");
    let meta=match fs::symlink_metadata(&path){
        Ok(m)=>m,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(false),Err(e)=>return Err(e.into())
    };
    let required=FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM;
    ensure!(meta.is_file()&&!meta.file_type().is_symlink()&&meta.len()<=MAX_INI&&meta.file_attributes()&required==required,
        "unowned desktop.ini in strict work layout; retained");
    let mut file=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
    let identity=super::ordinary_handle_identity(&file,false)?;
    ensure!(identity==crate::managed_local_security::identity(&path,false)?&&file.metadata()?.file_attributes()&required==required,
        "desktop.ini identity changed; retained");
    let mut bytes=Vec::new();(&mut file).take(MAX_INI+1).read_to_end(&mut bytes)?;
    let Some(icon)=owned_ini(&bytes)else{bail!("unowned desktop.ini contents; retained")};
    if let Some(icon)=icon{
        ensure!(known_icon_reference(&icon),"unqualified desktop.ini icon resource; retained");
    }
    ensure!(identity==crate::managed_local_security::identity(&path,false)?,"desktop.ini changed during verification");
    Ok(true)
}
fn ensure_attributes(file:&File,add:u32)->Result<bool>{
    let mut current:FILE_BASIC_INFO=unsafe{std::mem::zeroed()};
    let handle=file.as_raw_handle() as _;
    ensure!(unsafe{GetFileInformationByHandleEx(handle,FileBasicInfo,(&mut current as *mut FILE_BASIC_INFO).cast(),
        std::mem::size_of::<FILE_BASIC_INFO>() as u32)}!=0,"read work folder or desktop.ini attributes: {}",std::io::Error::last_os_error());
    if current.FileAttributes&add==add{return Ok(false)}
    // Zero timestamps mean leave them untouched; NORMAL cannot coexist
    // with other flags and is not independent metadata to preserve.
    let mut update:FILE_BASIC_INFO=unsafe{std::mem::zeroed()};
    update.FileAttributes=(current.FileAttributes|add)&!FILE_ATTRIBUTE_NORMAL;
    ensure!(unsafe{SetFileInformationByHandle(handle,FileBasicInfo,(&update as *const FILE_BASIC_INFO).cast(),
        std::mem::size_of::<FILE_BASIC_INFO>() as u32)}!=0,"write work folder or desktop.ini attributes: {}",std::io::Error::last_os_error());
    Ok(true)
}
fn open_ini(path:&Path,new:bool)->std::io::Result<File>{
    let mut opts=OpenOptions::new();
    opts.read(true).write(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL);
    if new{opts.create_new(true).attributes(FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM);}
    opts.open(path)
}
fn decorate_ini(work:&Path,icon:Option<&str>)->Result<bool>{
    let path=work.join("desktop.ini");
    let (mut file,new)=match open_ini(&path,true){
        Ok(f)=>(f,true),
        Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>(open_ini(&path,false)?,false),
        Err(e)=>return Err(e.into()),
    };
    let identity=super::ordinary_handle_identity(&file,false)?;
    ensure!(identity==crate::managed_local_security::identity(&path,false)?,"desktop.ini path changed");
    ensure!(file.metadata()?.len()<=MAX_INI,"retaining oversized/unowned desktop.ini");
    let mut original=Vec::new();
    if !new{
        (&mut file).take(MAX_INI+1).read_to_end(&mut original)?;
        let Some(prior_icon)=owned_ini(&original)else{
            // Never overwrite arbitrary pre-existing Shell configuration.
            bail!("retaining unowned desktop.ini; customization not enabled")
        };
        ensure!(prior_icon.as_deref().is_none_or(known_icon_reference),"retaining unowned desktop.ini icon reference");
        // A temporarily unavailable or old installed Desktop must not
        // remove a known existing working shared resource reference.
        if prior_icon.is_some()&&icon.is_none(){return ensure_attributes(&file,FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM)}
    }
    let desired=ini_bytes(icon);
    if original!=desired{
        // Only a newly created file or byte-exact recognized managed
        // format is writable. The small INI is not a file-data snapshot.
        ensure!(identity==crate::managed_local_security::identity(&path,false)?,"desktop.ini changed before write");
        if !new{
            file.seek(SeekFrom::Start(0))?;
            let mut check=Vec::new();(&mut file).take(MAX_INI+1).read_to_end(&mut check)?;
            ensure!(check==original,"desktop.ini changed before write");
        }
        file.seek(SeekFrom::Start(0))?;file.write_all(&desired)?;file.set_len(desired.len() as u64)?;file.sync_all()?;
        ensure!(identity==crate::managed_local_security::identity(&path,false)?,"desktop.ini changed during write");
        ensure_attributes(&file,FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM)?;
        return Ok(true)
    }
    ensure_attributes(&file,FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM)
}
/// Caller has already verified its exclusive Workspace/RootClaims owner.
/// Only that exact reserved .cloudsync-work leaf may be decorated.
pub(super) fn decorate_claimed_work(root:&Path,work:&Path,expected_legacy_key:&str)->Result<()>{
    decorate_claimed_work_with_icon(root,work,expected_legacy_key,installed_icon_module().as_deref())
}
fn decorate_claimed_work_with_icon(root:&Path,work:&Path,expected_legacy_key:&str,icon:Option<&str>)->Result<()>{
    ensure!(work==root.join(super::WORK)&&!expected_legacy_key.is_empty(),"invalid owned work directory decoration scope");
    let lease=super::ordinary_directory_lease(work)?;
    let identity=super::ordinary_handle_identity(&lease,true)?;
    ensure!(identity==crate::managed_local_security::identity(work,true)?&&
        super::file_key(work,&fs::symlink_metadata(work)?)==expected_legacy_key,"work directory identity changed");
    let attrs=OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(work)?;
    ensure!(super::ordinary_handle_identity(&attrs,true)?==identity,"work attribute handle changed");
    // Mark the real directory, preserving all independent attributes.
    let mut changed=ensure_attributes(&attrs,FILE_ATTRIBUTE_HIDDEN)?;
    // A foreign desktop.ini could contain unrelated Shell instructions.
    // Do not newly activate them by setting SYSTEM. Preserve it intact,
    // keep the reserved folder hidden and report only a cosmetic failure.
    changed|=decorate_ini(work,icon)?;
    changed|=ensure_attributes(&attrs,FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM)?;
    ensure!(identity==crate::managed_local_security::identity(work,true)?,"owned work path changed");
    if changed{
        let path:Vec<u16>=OsStr::new(&shell_path(work).unwrap_or_else(||work.to_string_lossy().into_owned())).encode_wide().chain(Some(0)).collect();
        unsafe{SHChangeNotify((SHCNE_ATTRIBUTES|SHCNE_UPDATEITEM) as i32,SHCNF_PATHW|SHCNF_FLUSHNOWAIT,
            path.as_ptr().cast(),std::ptr::null())};
    }
    Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::os::windows::fs::MetadataExt;
    #[test]
    fn workspace_owner_cosmetic_folder_repair_and_read_only_has_no_writes(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir(&root).unwrap();
        let w=super::super::Workspace::open(&root,&state).unwrap();
        let work=w.work.clone();let p=work.join("desktop.ini");
        let flags=FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM;
        assert_eq!(fs::metadata(&work).unwrap().file_attributes()&flags,flags);
        assert!(verify_owned_work_ini(&work).unwrap());
        let data=fs::read(&p).unwrap();let modified=fs::metadata(&p).unwrap().modified().unwrap();
        drop(w);
        let w=super::super::Workspace::open(&root,&state).unwrap();
        assert_eq!(fs::read(&p).unwrap(),data);
        assert_eq!(fs::metadata(&p).unwrap().modified().unwrap(),modified);
        drop(w);
        fs::remove_file(&p).unwrap(); // synthetic, only this test-owned INI
        let shared=super::super::Workspace::open_shared(&root,&state).unwrap();
        assert!(!p.exists(),"read-only opener wrote presentation metadata");
        drop(shared);
        let w=super::super::Workspace::open(&root,&state).unwrap();
        assert!(verify_owned_work_ini(&w.work).unwrap());
    }
    #[test]
    fn workspace_preserves_unknown_ini_and_sync_owner_still_opens(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir(&root).unwrap();let work=root.join(super::super::WORK);fs::create_dir(&work).unwrap();
        let p=work.join("desktop.ini");fs::write(&p,b"unrelated Shell data retained").unwrap();
        let w=super::super::Workspace::open(&root,&state).unwrap();
        assert_eq!(fs::read(&p).unwrap(),b"unrelated Shell data retained");
        let attrs=fs::metadata(&w.work).unwrap().file_attributes();
        assert_ne!(attrs&FILE_ATTRIBUTE_HIDDEN,0);assert_eq!(attrs&FILE_ATTRIBUTE_SYSTEM,0);
        assert!(verify_owned_work_ini(&w.work).is_err());
    }
    #[test]
    fn owned_registered_cfapi_work_name_icon_metadata_survives_local_exclusion(){
        if std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()!=Ok("1")
            ||std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref()!=Ok("1")
            ||std::env::var("CLOUDSYNC_INDEX_FOLDER_TEST").as_deref()!=Ok("1"){return}
        // Unique actual provider registration, never the user's workspace.
        let mut temp=crate::cloud::sync_root_tempdir("index-folder-owned-").unwrap();
        temp.disable_cleanup(true);let root=temp.path().join("root");let state=temp.path().join("state");
        fs::create_dir(&root).unwrap();let root=root.canonicalize().unwrap();
        struct Cleanup(Option<PathBuf>);
        impl Drop for Cleanup{
            fn drop(&mut self){if let Some(root)=&self.0{let _=crate::cloud::unregister(root);}}
        }
        let mut cleanup=Cleanup(Some(root.clone()));
        let provider=crate::cloud::Provider::start(&root,"http://127.0.0.1:9".into(),"index-folder-owned-fixture".into()).unwrap();
        assert!(crate::cloud::owned_root(&root).unwrap()&&crate::cloud::explorer_registered(&root).unwrap());
        let w=super::super::Workspace::open(&root,&state).unwrap();
        let work=w.work.clone();let p=work.join("desktop.ini");
        let flags=FILE_ATTRIBUTE_HIDDEN|FILE_ATTRIBUTE_SYSTEM;
        assert_eq!(fs::symlink_metadata(&work).unwrap().file_attributes()&flags,flags);
        assert!(verify_owned_work_ini(&work).unwrap());let bytes=fs::read(&p).unwrap();
        let _=crate::cloud::exclude_internal_work_dir(&root);
        assert!(crate::cloud::is_local_excluded_path(&work),"actual CFAPI work exclusion missing");
        assert_eq!(fs::symlink_metadata(&work).unwrap().file_attributes()&flags,flags);
        assert!(verify_owned_work_ini(&work).unwrap());
        assert_eq!(fs::read(&p).unwrap(),bytes);
        drop(w);
        let w=super::super::Workspace::open(&root,&state).unwrap();
        assert!(crate::cloud::is_local_excluded_path(&w.work));
        assert_eq!(fs::symlink_metadata(&w.work).unwrap().file_attributes()&flags,flags);
        assert!(verify_owned_work_ini(&w.work).unwrap());
        assert_eq!(fs::read(&p).unwrap(),bytes);
        println!("actual owned CFAPI excluded work H/S+managed desktop.ini survived owner reopen");
        drop(w);drop(provider);crate::cloud::unregister(&root).unwrap();
        assert!(!crate::cloud::owned_root(&root).unwrap()&&!crate::cloud::explorer_registered(&root).unwrap());
        cleanup.0=None;temp.disable_cleanup(false);
    }
}