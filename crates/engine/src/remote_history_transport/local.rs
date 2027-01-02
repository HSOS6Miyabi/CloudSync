//! Windows Local transport: actual native same-volume no-copy primitives.
//! No provider is marked Qualified here; caller needs scoped measured
//! capabilities and journal-armed single-use operation tickets.
use super::*;
use cloudsync_base::managed_local_security as security;
use crate::remote_history_journal::{FreshHistoryRootReservation,HistoryJournal,HistoryDirectoryReservation};
use cloudsync_store::remote_store::{Store,direct_local_path_lease,local_path,direct_local_file_id};
use cloudsync_base::remote_history::{archive_path,HISTORY_ROOT};
use anyhow::{Context,bail};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf},os::windows::fs::OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL};

const MARKER:&str=".cloudsync-history-owner-v1";
const MAX_MARKER:u64=1024;
const MAX_HISTORY_ENTRIES:usize=1_000_000;
#[path="local_browse_read.rs"] mod local_browse_read;
pub use local_browse_read::{DetachedLocalHistoryRead,CompletedLocalHistoryRead,DetachedLocalRecycleRead,CompletedLocalRecycleRead};
#[derive(Clone,Copy)]
enum LocalOwnedNamespace { History, Trash }
impl LocalOwnedNamespace {
 fn directory(self)->&'static str {match self{Self::History=>HISTORY_ROOT,Self::Trash=>".cloudsync-trash"}}
 fn marker(self)->&'static str { match self{Self::History=>MARKER,Self::Trash=>".cloudsync-trash-owner-v1"} }
 fn label(self)->&'static str {match self{Self::History=>"history",Self::Trash=>"trash"}}
 fn marker_relative(self)->String {format!("{}/{}",self.directory(),self.marker())}
}
fn marker_prefix(namespace:LocalOwnedNamespace,scope:[u8;32],owner:[u8;32])->String{
 format!("CloudSync remote {} marker v1\nscope={}\nowner={}\nnonce=",namespace.label(),::hex::encode(scope),::hex::encode(owner))
}
fn marker_bytes(namespace:LocalOwnedNamespace,scope:[u8;32],owner:[u8;32],nonce:&str)->Result<Vec<u8>>{
 ensure!(scope!=[0;32]&&owner!=[0;32]&&!nonce.is_empty()&&nonce.len()<=128&&nonce.bytes().all(|b|b.is_ascii_hexdigit()),"invalid history marker reservation");
 Ok(format!("{}{nonce}\n",marker_prefix(namespace,scope,owner)).into_bytes())
}
fn root_for(store:&Store)->Result<PathBuf>{
 let Store::Local(root)=store else{bail!("native local history adapter unavailable")};
 ensure!(root.is_absolute()&&root.canonicalize()?==*root,"local history root not canonical");
 security::ordinary(root,true)?;security::local_ntfs(root)?;Ok(root.clone())
}
fn absent(path:&Path)->Result<bool>{
 match path.symlink_metadata(){Ok(_)=>Ok(false),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}
}
fn open_observe(path:&Path)->Result<File>{
 security::ordinary(path,false)?;
 let f=OpenOptions::new().access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
   .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
 security::locked_path_matches(&f,path)?;Ok(f)
}
/// The final native mutation uses a very short no-write/no-delete-sharing
/// handle, sharing readers. No payload read, waiting or retry under it.
fn open_mutation(path:&Path)->Result<File>{
 security::ordinary(path,false)?;
 let f=OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE)
   .share_mode(FILE_SHARE_READ)
   .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
 security::locked_path_matches(&f,path)?;Ok(f)
}
fn receipt(file:&File,relative:&str)->Result<HistoryObjectReceipt>{
 let(id,version,size)=cloudsync_transfer_io::source::ordinary_identity_and_generation_handle(file)?;
 let out=HistoryObjectReceipt{relative:relative.into(),object_id:id,object_version:version,stored_bytes:Some(size)};
 out.validate()?;Ok(out)
}
#[repr(C)] struct NtUnicodeString{length:u16,maximum_length:u16,buffer:*const u16}
#[repr(C)] struct NtObjectAttributes{length:u32,root:*mut std::ffi::c_void,name:*const NtUnicodeString,attributes:u32,descriptor:*const std::ffi::c_void,qos:*const std::ffi::c_void}
#[repr(C)] struct NtIoStatusBlock{status_or_pointer:usize,information:usize}
#[link(name="ntdll")] unsafe extern "system"{
 fn NtCreateFile(file:*mut *mut std::ffi::c_void,access:u32,attributes:*const NtObjectAttributes,io:*mut NtIoStatusBlock,
  allocation:*const i64,file_attributes:u32,share:u32,disposition:u32,options:u32,ea:*const std::ffi::c_void,ea_len:u32)->i32;
 fn RtlNtStatusToDosError(status:i32)->u32;
}
/// Open an ordinary leaf directly relative to an already-held, already-verified
/// parent directory handle (`FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES`, no
/// `FILE_SHARE_DELETE`). Eliminates per-leaf drive-root ancestor re-traversal
/// and `canonicalize()` while preserving no-follow, no-recall, and non-blocking
/// shared read/write/delete semantics.
fn open_observe_in_parent(parent:&File,leaf_utf16:&[u16])->Result<File>{
 use std::{os::windows::io::{AsRawHandle,FromRawHandle},ptr::{null,null_mut}};
 use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
 ensure!(!leaf_utf16.is_empty()&&leaf_utf16.len()<=255&&!leaf_utf16.contains(&0)&&
  !leaf_utf16.contains(&(b'/' as u16))&&!leaf_utf16.contains(&(b'\\' as u16)),"invalid observed leaf name");
 let len=u16::try_from(leaf_utf16.len()*2)?;
 let native=NtUnicodeString{length:len,maximum_length:len,buffer:leaf_utf16.as_ptr()};
 // OBJ_CASE_INSENSITIVE = 0x40; SYNCHRONIZE = 0x00100000;
 // FILE_OPEN = 1; FILE_SYNCHRONOUS_IO_NONALERT(0x20) | FILE_NON_DIRECTORY_FILE(0x40) |
 // FILE_OPEN_REPARSE_POINT(0x00200000) | FILE_OPEN_NO_RECALL(0x00400000).
 let attrs=NtObjectAttributes{length:size_of::<NtObjectAttributes>()as u32,root:parent.as_raw_handle(),name:&native,attributes:0x40,descriptor:null(),qos:null()};
 let mut io=NtIoStatusBlock{status_or_pointer:0,information:0};let mut handle=null_mut();
 let status=unsafe{NtCreateFile(&mut handle,FILE_READ_ATTRIBUTES|0x00100000,&attrs,&mut io,null(),0,
  FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,1,0x20|0x40|0x00200000|0x00400000,null(),0)};
 if status!=0{return Err(std::io::Error::from_raw_os_error(unsafe{RtlNtStatusToDosError(status)}as i32).into())}
 ensure!(!handle.is_null(),"native leaf observe returned no handle");
 Ok(unsafe{File::from_raw_handle(handle)})
}
pub(super) fn canonical_parent_prefix_utf16(folder:&Path)->Result<Vec<u16>>{
 use std::os::windows::ffi::OsStrExt;
 security::ordinary(folder,true)?;
 let mut prefix:Vec<u16>=folder.canonicalize()?.as_os_str().encode_wide().collect();
 if prefix.last().copied()!=Some(b'\\' as u16){prefix.push(b'\\' as u16);}
 Ok(prefix)
}
fn locked_path_matches_in_parent(f:&File,canonical_parent_prefix:&[u16],leaf_utf16:&[u16],buf:&mut Vec<u16>)->Result<()>{
 use std::os::windows::io::AsRawHandle;
 use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
 if buf.len()<32768{buf.resize(32768,0);}
 let n=unsafe{GetFinalPathNameByHandleW(f.as_raw_handle() as _,buf.as_mut_ptr(),buf.len() as u32,0)} as usize;
 ensure!(n>0&&n<buf.len(),"locked path unavailable");
 let expected_len=canonical_parent_prefix.len().checked_add(leaf_utf16.len()).context("locked path length overflow")?;
 let fold=|c:u16|if (65..=90).contains(&c){c+32}else{c};
 ensure!(n==expected_len&&buf[..n].iter().copied().map(fold)
  .eq(canonical_parent_prefix.iter().chain(leaf_utf16.iter()).copied().map(fold)),
  "locked path identity changed");
 Ok(())
}
pub(super) fn observe_leaf_in_held_parent(parent:&File,canonical_parent_prefix:&[u16],leaf_utf16:&[u16],
 relative:&str,path_buf:&mut Vec<u16>)->Result<HistoryObjectReceipt>{
 let file=open_observe_in_parent(parent,leaf_utf16)?;
 let out=receipt(&file,relative)?;
 locked_path_matches_in_parent(&file,canonical_parent_prefix,leaf_utf16,path_buf)?;
 Ok(out)
}
/// Native batch directory enumerator directly on a held directory handle via
/// `GetFileInformationByHandleEx(FileFullDirectoryInfo)` using a 64 KiB
/// aligned buffer. Yields `(utf8_name, utf16_name, file_attributes)` with zero
/// per-entry `FindFirstFileW` path re-lookup or extra `stat` syscall.
pub(super) struct BatchDirIter{
 buf:Vec<u64>,
 offset:usize,
 valid_bytes:usize,
 first_call:bool,
 done:bool,
}
impl BatchDirIter{
 pub(super) fn new()->Self{Self{buf:vec![0u64;8192],offset:0,valid_bytes:0,first_call:true,done:false}}
 pub(super) fn next_entry(&mut self,dir:&File)->Result<Option<(String,Vec<u16>,u32)>>{
  use std::os::windows::io::AsRawHandle;
  use windows_sys::Win32::{
   Foundation::{ERROR_NO_MORE_FILES,GetLastError},
   Storage::FileSystem::{GetFileInformationByHandleEx,FileFullDirectoryInfo,FileFullDirectoryRestartInfo,FILE_FULL_DIR_INFO},
  };
  loop{
   if self.done{return Ok(None)}
   if self.offset>=self.valid_bytes{
    let class=if self.first_call{self.first_call=false;FileFullDirectoryRestartInfo}else{FileFullDirectoryInfo};
    let byte_len=(self.buf.len()*8) as u32;
    let ok=unsafe{GetFileInformationByHandleEx(dir.as_raw_handle() as _,class,self.buf.as_mut_ptr().cast(),byte_len)};
    if ok==0{
     let err=unsafe{GetLastError()};
     if err==ERROR_NO_MORE_FILES{self.done=true;return Ok(None)}
     return Err(std::io::Error::from_raw_os_error(err as i32).into());
    }
    self.offset=0;
    self.valid_bytes=byte_len as usize;
   }
   let base=self.buf.as_ptr().cast::<u8>();
   let entry_ptr=unsafe{base.add(self.offset).cast::<FILE_FULL_DIR_INFO>()};
   let next_offset=unsafe{(*entry_ptr).NextEntryOffset} as usize;
   let name_bytes=unsafe{(*entry_ptr).FileNameLength} as usize;
   let attrs=unsafe{(*entry_ptr).FileAttributes};
   let name_offset=self.offset+std::mem::offset_of!(FILE_FULL_DIR_INFO,FileName);
   ensure!(name_bytes%2==0&&name_offset.saturating_add(name_bytes)<=self.valid_bytes,"native batch directory entry bounds invalid");
   let wide=unsafe{std::slice::from_raw_parts(base.add(name_offset).cast::<u16>(),name_bytes/2)};
   if next_offset==0{self.offset=self.valid_bytes;}else{
    ensure!(self.offset.saturating_add(next_offset)<=self.valid_bytes,"native batch directory next offset invalid");
    self.offset+=next_offset;
   }
   if wide==[b'.' as u16]||wide==[b'.' as u16,b'.' as u16]{continue;}
   let name=String::from_utf16(wide).map_err(|_|anyhow::anyhow!("non-Unicode directory entry"))?;
   return Ok(Some((name,wide.to_vec(),attrs)));
  }
 }
}
/// Metadata-only ordinary native object observation for an explicit owner
/// request. Reuse the existing exact ancestor path leases and shared leaf
/// generation primitive. Nothing is downloaded, hashed from payload, copied,
/// locked against data writes, or granted a mutation capability by this API.
/// `expected` is an optional already-recorded index metadata constraint, not
/// content proof; a native USN still cannot detect every mapped-write ABA.
pub fn observe_local_management_existing_object(root:&Path,relative:&str,expected:Option<&cloudsync_base::model::Entry>)
 ->Result<cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectMetadata>{
 use cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectMetadata;
 ensure!(cloudsync_base::model::valid_path(relative)&&root.is_absolute()&&root.canonicalize()?==root,
  "native management observation requires a canonical selected root and exact stored path");
 let(path,parents)=direct_local_path_lease(root,relative)?.context("native management observation parent absent")?;
 let root_slot=parents.len().checked_sub(relative.split('/').count()).context("native observed root ancestor unavailable")?;
 let root_handle=parents.get(root_slot).context("native observed root handle unavailable")?;
 let parent_handle=parents.last().context("native observed parent unavailable")?;
 let root_id=cloudsync_base::model::ordinary_directory_full_identity_handle(root_handle)?;
 let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parent_handle)?;
 let file=open_observe(&path)?;
 // The native helper resolves the current exact object with ordinary/no-recall
 // checks. Do not expose a case alias as a second observed logical path.
 ensure!(path.canonicalize()?==path,"native observed stored path spelling differs");
 let native=receipt(&file,relative)?;
 let stored_bytes=native.stored_bytes.context("native observed extent missing")?;
 if let Some(e)=expected{
  ensure!(e.kind=="file"&&e.valid()&&!e.file_key.is_empty()&&e.size==stored_bytes,"native object differs from recorded ordinary extent");
  let legacy=cloudsync_base::model::ordinary_handle_identity(&file,false)?;
  let (volume,object)=legacy.split_once(':').context("native observed legacy identity unavailable")?;
  let legacy=format!("{:x}:{:x}",u32::from_str_radix(volume,16)?,u64::from_str_radix(object,16)?);
  let modified=file.metadata()?.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().min(u64::MAX as u128) as u64;
  ensure!(legacy==e.file_key&&modified==e.modified,"native object differs from recorded ordinary metadata");
 }
 security::locked_path_matches(&file,&path)?;
 ensure!(receipt(&file,relative)?==native,"native observed file generation changed");
 let actual=UnqualifiedStoredObjectMetadata{relative:relative.into(),root_id,parent_id,object_id:native.object_id,
  version:native.object_version,stored_bytes,condition:None};
 actual.validate()?;Ok(actual)
}

/// Private shared primitive, never a user-facing or journal authorization.
/// Typed callers hold actual namespace root/marker leases and qualify both
/// exact parent ledgers before this helper; no fallback copy or overwrite.
/// All parent leases remain held over single native rename and readback.
/// Same actual native move, with a content witness for the operation-owned
/// generation transition. A native rename/last-handle close may advance NTFS
/// USN/ChangeTime. Do not declare a stale pre-close version to be the final one.
/// Pre/post content is streamed into a bounded hash, never another file, and
/// the destructive no-write/no-delete handle exists only across the rename.
fn move_exact_leaf(root:&Path,source_rel:&str,target_rel:&str,
 source_parent:Option<&str>,target_parent:&str,expected_id:&str,expected_version:&str,
 expected_bytes:Option<u64>)->Result<(HistoryObjectReceipt,HistoryObjectReceipt)>{
 let(old,new,_)=move_exact_leaf_verified(root,source_rel,target_rel,source_parent,target_parent,expected_id,expected_version,expected_bytes)?;
 Ok((old,new))
}
fn move_exact_leaf_verified(root:&Path,source_rel:&str,target_rel:&str,
 source_parent:Option<&str>,target_parent:&str,expected_id:&str,expected_version:&str,
 expected_bytes:Option<u64>)->Result<(HistoryObjectReceipt,HistoryObjectReceipt,cloudsync_base::ordinary_file::Identity)>{
 move_exact_leaf_verified_impl(root,source_rel,target_rel,source_parent,target_parent,expected_id,expected_version,expected_bytes,None,||Ok(()))
}
fn stable_move_metadata(file:&File)->Result<(u64,u32,u64)>{
 use std::os::windows::fs::MetadataExt;
 let m=file.metadata()?;
 // Last-access, ChangeTime and USN may be changed by our read/rename/close,
 // and Windows NTFS File System Tunneling (KB172190) may update CreationTime
 // when renaming into a path whose prior occupant was deleted within 15s.
 // Last-write time, attributes and actual extent must be preserved alongside
 // the held native FileId and verified post-move BLAKE3 payload.
 Ok((m.last_write_time(),m.file_attributes(),m.file_size()))
}
fn move_exact_leaf_verified_impl(root:&Path,source_rel:&str,target_rel:&str,
 source_parent:Option<&str>,target_parent:&str,expected_id:&str,expected_version:&str,
 expected_bytes:Option<u64>,expected_b3:Option<[u8;32]>,after_native_close:impl FnOnce()->Result<()>)->Result<(HistoryObjectReceipt,HistoryObjectReceipt,cloudsync_base::ordinary_file::Identity)>{
 ensure!(source_rel.to_lowercase()!=target_rel.to_lowercase(),"native move requires distinct paths");
 let(source,source_parents)=direct_local_path_lease(root,source_rel)?.context("native move source ancestor missing")?;
 let(target,target_parents)=direct_local_path_lease(root,target_rel)?.context("native move target ancestor missing")?;
 let sid=cloudsync_base::model::ordinary_directory_full_identity_handle(source_parents.last().context("native source parent")?)?;
 let tid=cloudsync_base::model::ordinary_directory_full_identity_handle(target_parents.last().context("native target parent")?)?;
 ensure!(source_parent.is_none_or(|p|p==sid)&&tid==target_parent&&absent(&target)?,
  "native move parent changed or destination occupied");
 // Read while normally shared, not under the destructive share fence.
 let mut reader=open_observe(&source)?;
 let expected=receipt(&reader,source_rel)?;
 ensure!(expected.object_id==expected_id&&expected.object_version==expected_version&&expected_bytes.is_none_or(|v|expected.stored_bytes==Some(v)),
  "native move source generation changed");
 let meta=stable_move_metadata(&reader)?;
 let size=expected.stored_bytes.context("native move extent missing")?;
 let content=cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut std::io::sink(),size)?;
 ensure!(expected_b3.is_none_or(|b|content.digest==::hex::encode(b))&&content.size==size&&receipt(&reader,source_rel)?==expected&&stable_move_metadata(&reader)?==meta,"native move source changed during shared content proof");
 security::locked_path_matches(&reader,&source)?;
 drop(reader);
 let file=open_mutation(&source)?;
 let old=receipt(&file,source_rel)?;
 ensure!(old==expected&&stable_move_metadata(&file)?==meta&&absent(&target)?,"native move predecessor changed before dispatch");
 security::locked_path_matches(&file,&source)?;
 security::rename_locked(&file,&target)?;
 security::locked_path_matches(&file,&target)?;
 let held=receipt(&file,target_rel)?;
 ensure!(held.object_id==old.object_id&&held.stored_bytes==old.stored_bytes&&stable_move_metadata(&file)?==meta,"native move held physical content metadata changed");
 drop(file);
 after_native_close()?;
 cloudsync_base::model::sync_dir(source.parent().context("native source parent path")?)?;
 cloudsync_base::model::sync_dir(target.parent().context("native destination parent path")?)?;
 ensure!(absent(&source)?,"native move original path not absent");
 let mut file=open_observe(&target)?;
 let object=receipt(&file,target_rel)?;
 ensure!(object.object_id==held.object_id&&object.stored_bytes==old.stored_bytes&&stable_move_metadata(&file)?==meta,"native move post-dispatch identity/extent or content metadata changed");
 let post=cloudsync_base::ordinary_file::copy_checked(&mut file,&mut std::io::sink(),size)?;
 ensure!(post==content&&receipt(&file,target_rel)?==object&&stable_move_metadata(&file)?==meta,"native move post-dispatch payload or generation changed");
 security::locked_path_matches(&file,&target)?;
 // Resolve the exact final name again under held parent leases. A newly
 // arrived same-size different native object cannot be adopted.
 let current=open_observe(&target)?;
 ensure!(receipt(&current,target_rel)?==object&&absent(&source)?,"native move final namespace/generation changed");
 security::locked_path_matches(&current,&target)?;
 Ok((old,object,content))
}
/// Shared single-file native irreversible disposition. The caller provides
/// the actual held namespace/parent qualification and an armed exact ticket;
/// this helper itself cannot authorize deletion and never uses OS recycle,
/// recursive deletion, payload copies or retries.
fn delete_exact_leaf(root:&Path,relative:&str,expected_parent:&str,
 expected_id:&str,expected_version:&str,expected_bytes:Option<u64>)->Result<HistoryObjectReceipt>{
 let(path,parents)=direct_local_path_lease(root,relative)?.context("permanent leaf ancestor absent")?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("permanent held parent")?)?==expected_parent,
  "permanent leaf parent changed");
 let file=open_mutation(&path)?;let old=receipt(&file,relative)?;
 ensure!(old.object_id==expected_id&&old.object_version==expected_version&&expected_bytes.is_none_or(|n|old.stored_bytes==Some(n)),
  "permanent leaf generation changed");
 security::locked_path_matches(&file,&path)?;
 security::delete_locked(&file)?;drop(file);
 cloudsync_base::model::sync_dir(path.parent().context("permanent leaf parent path")?)?;
 ensure!(absent(&path)?,"permanent leaf absence unconfirmed");
 Ok(old)
}

/// Create and receive the actual new directory handle atomically. CreateDirectoryW
/// followed by a new path lookup could adopt a same-name replacement in between.
fn create_directory(parent:&File,leaf:&std::ffi::OsStr)->Result<File>{
 use std::{os::windows::{ffi::OsStrExt,io::{AsRawHandle,FromRawHandle}},ptr::{null,null_mut}};
 let _=cloudsync_base::model::ordinary_directory_full_identity_handle(parent)?;
 let name=leaf.encode_wide().collect::<Vec<u16>>();
 ensure!(!name.is_empty()&&name.len()<=255&&!name.contains(&0)&&!name.contains(&(b'/' as u16))&&!name.contains(&(b'\\' as u16))&&leaf!=std::ffi::OsStr::new(".")&&leaf!=std::ffi::OsStr::new(".."),"invalid history directory leaf");
 let len=u16::try_from(name.len()*2)?;let native=NtUnicodeString{length:len,maximum_length:len,buffer:name.as_ptr()};
 let attrs=NtObjectAttributes{length:size_of::<NtObjectAttributes>()as u32,root:parent.as_raw_handle(),name:&native,attributes:0x40,descriptor:null(),qos:null()};
 let mut io=NtIoStatusBlock{status_or_pointer:0,information:0};let mut handle=null_mut();
 // FILE_GENERIC_READ, FILE_SHARE_READ|WRITE, FILE_CREATE,
 // FILE_DIRECTORY_FILE|FILE_SYNCHRONOUS_IO_NONALERT|FILE_OPEN_REPARSE_POINT.
 let status=unsafe{NtCreateFile(&mut handle,FILE_GENERIC_READ,&attrs,&mut io,null(),0x10,FILE_SHARE_READ|FILE_SHARE_WRITE,2,1|32|0x00200000,null(),0)};
 if status!=0{return Err(std::io::Error::from_raw_os_error(unsafe{RtlNtStatusToDosError(status)}as i32).into())}
 ensure!(!handle.is_null(),"native directory create returned no handle");
 let file=unsafe{File::from_raw_handle(handle)};
 ensure!(io.information==2,"native directory create disposition not FILE_CREATED");
 let _=cloudsync_base::model::ordinary_directory_full_identity_handle(&file)?;Ok(file)
}
/// Marker and exact ancestor handles remain held across the short operation.
struct RootLease{_parents:Vec<File>,_marker:File}
struct NativeNamespaceProof {
 root_id:String,namespace_id:String,marker_id:String,marker_version:String,marker_b3:[u8;32],
}
impl NativeNamespaceProof {
 fn into_history(self)->ScopeProof {ScopeProof{root_id:self.root_id,history_folder_id:self.namespace_id,marker_id:self.marker_id,marker_version:self.marker_version,marker_b3:self.marker_b3}}
}
fn inspect_namespace_marker(namespace:LocalOwnedNamespace,root:&Path,scope:[u8;32],owner:[u8;32],expected_nonce:Option<&str>)->Result<(NativeNamespaceProof,RootLease)>{
 let marker_rel=namespace.marker_relative();
 let(path,parents)=direct_local_path_lease(root,&marker_rel)?.context("history root parent unavailable")?;
 let mut marker=OpenOptions::new().access_mode(FILE_GENERIC_READ)
   .share_mode(FILE_SHARE_READ)
   .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
 security::locked_path_matches(&marker,&path)?;
 let before=receipt(&marker,&marker_rel)?;
 ensure!(before.stored_bytes.is_some_and(|n|n<=MAX_MARKER),"history marker too large");
 let mut bytes=Vec::new();(&mut marker).take(MAX_MARKER+1).read_to_end(&mut bytes)?;
 let after=receipt(&marker,&marker_rel)?;
 ensure!(before==after&&before.stored_bytes==Some(bytes.len()as u64),"history marker changed");
 let prefix=marker_prefix(namespace,scope,owner);let value=std::str::from_utf8(&bytes)?;
 let nonce=value.strip_prefix(&prefix).and_then(|v|v.strip_suffix('\n')).context("history marker owner/scope differs")?;
 ensure!(marker_bytes(namespace,scope,owner,nonce)?==bytes&&expected_nonce.is_none_or(|n|n==nonce),"history marker nonce differs");
 let proof=NativeNamespaceProof{root_id:cloudsync_base::model::ordinary_directory_full_identity(root)?,
   namespace_id:cloudsync_base::model::ordinary_directory_full_identity(path.parent().context("owned marker parent")?)?,
   marker_id:before.object_id,marker_version:before.object_version,marker_b3:*blake3::hash(&bytes).as_bytes()};
 Ok((proof,RootLease{_parents:parents,_marker:marker}))
}
fn inspect_marker(root:&Path,scope:[u8;32],owner:[u8;32],expected_nonce:Option<&str>)->Result<(ScopeProof,RootLease)>{
 let (native,lease)=inspect_namespace_marker(LocalOwnedNamespace::History,root,scope,owner,expected_nonce)?;
 Ok((native.into_history(),lease))
}
/// Pure observation before the journal reserves a new root. No create/open
/// existing marker as owner. Exact current root generation accompanies absence.
fn observe_fresh_namespace(store:&Store,namespace:LocalOwnedNamespace)->Result<Option<String>>{
 let root=root_for(store)?;
 let(path,_parents)=direct_local_path_lease(&root,namespace.directory())?.context("owned root ancestor unavailable")?;
 if absent(&path)?{Ok(Some(cloudsync_base::model::ordinary_directory_full_identity(&root)?))}else{Ok(None)}
}
pub fn observe_fresh_root(store:&Store)->Result<Option<String>>{
 observe_fresh_namespace(store,LocalOwnedNamespace::History)
}
/// Caller retains the armed ticket for its journal CAS. Create-only native
/// directory+marker, no adoption or cleanup of uncertain existing evidence.
fn create_fresh_namespace(store:&Store,namespace:LocalOwnedNamespace,scope:[u8;32],owner:[u8;32],root_id:&str,nonce:&str)->Result<NativeNamespaceProof>{
 let root=root_for(store)?;
 let(path,parents)=direct_local_path_lease(&root,namespace.directory())?.context("owned root ancestor unavailable")?;
 let parent=parents.last().context("history root held parent")?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parent)?==root_id&&absent(&path)?,"history fresh root no longer absent/exact");
 let created=create_directory(parent,path.file_name().context("history root leaf")?)?;
 let history_id=cloudsync_base::model::ordinary_directory_full_identity_handle(&created)?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity(&path)?==history_id,"new history directory path differs from returned native handle");
 let marker_rel=namespace.marker_relative();
 let(marker_path,_history_parents)=direct_local_path_lease(&root,&marker_rel)?.context("fresh history directory unavailable")?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity(&path)?==history_id,"fresh history directory replaced");
 let bytes=marker_bytes(namespace,scope,owner,nonce)?;
 let mut marker=security::open_move_locked(&marker_path,true)?;
 let id=direct_local_file_id(&marker)?;
 marker.write_all(&bytes)?;marker.sync_all()?;drop(marker);
 cloudsync_base::model::sync_dir(&path)?;cloudsync_base::model::sync_dir(&root)?;
 let(proof,_lease)=inspect_namespace_marker(namespace,&root,scope,owner,Some(nonce))?;
 ensure!(proof.root_id==root_id&&proof.namespace_id==history_id&&proof.marker_id==id,"fresh history root receipt changed");
 Ok(proof)
}
pub(crate) fn create_fresh_root(store:&Store,ticket:&FreshHistoryRootReservation)->Result<ScopeProof>{
 Ok(create_fresh_namespace(store,LocalOwnedNamespace::History,ticket.scope(),ticket.owner(),ticket.root_id(),ticket.marker_nonce())?.into_history())
}
/// Reconcile only a known pending root creation with exact nonce. Caller
/// must compare to its armed SQL reservation; never discover/adopt by name.
pub(crate) fn inspect_reserved_root(store:&Store,scope:[u8;32],owner:[u8;32],root_id:&str,nonce:&str)->Result<ScopeProof>{
 let root=root_for(store)?;
 let(proof,_lease)=inspect_marker(&root,scope,owner,Some(nonce))?;
 ensure!(proof.root_id==root_id,"reserved history root changed");Ok(proof)
}
use crate::remote_history_journal::{TrashRootProof,FreshTrashRootReservation,
 TrashDirectoryReservation,OwnedTrashAuthority};
fn trash_receipt(native:NativeNamespaceProof)->TrashRootProof{
 TrashRootProof{root_id:native.root_id,trash_folder_id:native.namespace_id,
  marker_id:native.marker_id,marker_version:native.marker_version,marker_b3:native.marker_b3}
}
fn observation_digest<T:serde::Serialize>(value:T)->Result<[u8;32]>{
 Ok(*blake3::hash(&serde_json::to_vec(&value)?).as_bytes())
}
pub(crate) fn observe_fresh_trash_root(store:&Store)->Result<Option<(String,[u8;32])>>{
 let Some(id)=observe_fresh_namespace(store,LocalOwnedNamespace::Trash)? else{return Ok(None)};
 let proof=observation_digest(("owned-trash-root-absence-v1",&id))?;
 Ok(Some((id,proof)))
}
pub(crate) fn create_fresh_trash_root(store:&Store,ticket:&FreshTrashRootReservation)->Result<(TrashRootProof,[u8;32])>{
 let native=create_fresh_namespace(store,LocalOwnedNamespace::Trash,ticket.scope(),ticket.owner(),ticket.root_id(),ticket.marker_nonce())?;
 let proof=trash_receipt(native);
 let readback=observation_digest(("owned-trash-root-created-v1",ticket.scope(),ticket.owner(),ticket.marker_nonce(),&proof))?;
 Ok((proof,readback))
}
pub(crate) fn inspect_reserved_trash_root(store:&Store,scope:[u8;32],owner:[u8;32],root_id:&str,nonce:&str)->Result<(TrashRootProof,[u8;32])>{
 let root=root_for(store)?;
 let(native,_lease)=inspect_namespace_marker(LocalOwnedNamespace::Trash,&root,scope,owner,Some(nonce))?;
 let proof=trash_receipt(native);ensure!(proof.root_id==root_id,"reserved trash root changed");
 let readback=observation_digest(("owned-trash-root-created-v1",scope,owner,nonce,&proof))?;
 Ok((proof,readback))
}
fn trash_directory_valid(relative:&str)->Result<()>{
 let mut parts=relative.split('/');let group=parts.next().context("trash group missing")?;
 ensure!(group.len()==32&&group.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))&&
  parts.next().is_none_or(|p|matches!(p,"current"|"history"))&&
  cloudsync_base::model::valid_path(relative)&&!cloudsync_base::model::has_reserved_dot_segment(relative)&&relative.split('/').count()<=128,
  "invalid owned trash directory");
 Ok(())
}
pub(crate) struct LocalOwnedTrashTransport{root:PathBuf,proof:TrashRootProof,scope:[u8;32],owner:[u8;32]}
impl LocalOwnedTrashTransport{
 pub(crate) fn open(store:&Store,journal:&HistoryJournal,authority:&OwnedTrashAuthority)->Result<Self>{
  Self::open_readonly(store,&journal.read_view(),authority)
 }
 fn open_readonly(store:&Store,journal:&crate::remote_history_journal::HistoryReadView<'_>,authority:&OwnedTrashAuthority)->Result<Self>{
  let root=root_for(store)?;
  let proof=authority.proof().clone();let scope=authority.scope();let owner=authority.owner();
  let current=journal.require_owned_trash_root(&proof)?;
  ensure!(current.scope()==scope&&current.owner()==owner,"trash journal scope changed");
  let this=Self{root,proof,scope,owner};let _=this.lease()?;Ok(this)
 }
 fn lease(&self)->Result<RootLease>{
  let(native,lease)=inspect_namespace_marker(LocalOwnedNamespace::Trash,&self.root,self.scope,self.owner,None)?;
  ensure!(trash_receipt(native)==self.proof,"owned trash marker/root changed");Ok(lease)
 }
 fn verify_directory(&self,journal:&HistoryJournal,relative:&str)->Result<String>{
  self.verify_directory_readonly(&journal.read_view(),relative)
 }
 fn verify_directory_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,relative:&str)->Result<String>{
  let current=journal.require_owned_trash_root(&self.proof)?;
  ensure!(current.scope()==self.scope&&current.owner()==self.owner,"trash journal scope changed");
  if relative.is_empty(){return Ok(self.proof.trash_folder_id.clone());}
  trash_directory_valid(relative)?;
  let mut parent=self.proof.trash_folder_id.clone();let mut path=String::new();
  for segment in relative.split('/'){
   if !path.is_empty(){path.push('/');}path.push_str(segment);
   let full=format!("{}/{}",LocalOwnedNamespace::Trash.directory(),path);
   let id=cloudsync_base::model::ordinary_directory_full_identity(&local_path(&self.root,&full)?)?;
   journal.require_trash_directory(&self.proof,&path,&id,&parent)?;parent=id;
  }
  Ok(parent)
 }
 pub(crate) fn observe_fresh_directory(&self,journal:&HistoryJournal,relative:&str)->Result<Option<(String,[u8;32])>>{
  trash_directory_valid(relative)?;
  let _root=self.lease()?;
  let full=format!("{}/{}",LocalOwnedNamespace::Trash.directory(),relative);
  let(path,parents)=direct_local_path_lease(&self.root,&full)?.context("trash directory parent missing")?;
  let id=self.verify_directory(journal,relative.rsplit_once('/').map_or("",|(p,_)|p))?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("trash held parent")?)?==id,"trash directory parent changed");
  if !absent(&path)?{return Ok(None)}
  Ok(Some((id.clone(),observation_digest(("owned-trash-dir-absence-v1",self.scope,self.owner,relative,&id))?)))
 }
 pub(crate) fn create_owned_directory(&self,journal:&HistoryJournal,ticket:&TrashDirectoryReservation)->Result<(String,[u8;32])>{
  ensure!(ticket.scope()==self.scope&&ticket.owner()==self.owner,"trash directory ticket scope changed");
  let relative=ticket.relative();trash_directory_valid(relative)?;let _root=self.lease()?;
  let full=format!("{}/{}",LocalOwnedNamespace::Trash.directory(),relative);
  let(path,parents)=direct_local_path_lease(&self.root,&full)?.context("trash directory parent missing")?;
  let held=parents.last().context("trash held parent")?;
  let parent=self.verify_directory(journal,relative.rsplit_once('/').map_or("",|(p,_)|p))?;
  ensure!(parent==ticket.parent_id()&&cloudsync_base::model::ordinary_directory_full_identity_handle(held)?==parent&&absent(&path)?,"trash directory target/parent changed");
  let created=create_directory(held,path.file_name().context("trash directory leaf")?)?;
  let id=cloudsync_base::model::ordinary_directory_full_identity_handle(&created)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity(&path)?==id,"new trash directory changed");
  cloudsync_base::model::sync_dir(path.parent().context("trash parent directory")?)?;
  let proof=observation_digest(("owned-trash-dir-created-v1",self.scope,self.owner,relative,&parent,&id))?;
  Ok((id,proof))
 }
}

use crate::remote_history_journal::{ArmedHistoryGroupMember,ArmedHistoryReactivationMember,RecentHistoryAuthority};
use crate::remote_recycle_transport::{OwnedRecycleLeafPlan,owned_group_leaf_plan,owned_reactivation_leaf_plan};
use cloudsync_base::remote_history::{HistoryGroupAction,HistoryGroupLocation,HistoryGroupReceipt,HistoryGroupMember,
 GroupDeleteKind,QualifiedHistoryGroup,QualifiedHistoryReactivation};
impl LocalOwnedTrashTransport{
 fn parent_for(&self,journal:&HistoryJournal,history:Option<&LocalHistoryTransport>,relative:&str)->Result<String>{
  self.parent_for_readonly(&journal.read_view(),history,relative)
 }
 fn parent_for_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,history:Option<&LocalHistoryTransport>,relative:&str)->Result<String>{
  let expected=if let Some(tail)=relative.strip_prefix(".cloudsync-trash/"){
   let(parent,_)=tail.rsplit_once('/').context("trash member missing parent")?;
   self.verify_directory_readonly(journal,parent)?
  }else if relative.starts_with(".cloudsync-history/"){
   let history=history.context("history parent has no actual owner")?;
   let _=history.archive_path(relative)?;
   history.verify_archive_parent_readonly(journal,relative)?
  }else{
   let _=archive_path(relative,0)?;
   let(_,parents)=direct_local_path_lease(&self.root,relative)?.context("ordinary group parent missing")?;
   cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("ordinary group parent")?)?
  };
  Ok(expected)
 }
 fn perform_owned_leaf(&self,journal:&HistoryJournal,history:Option<&LocalHistoryTransport>,
 plan:OwnedRecycleLeafPlan,member:&HistoryGroupMember,source_id:&str,source_version:&str,op:&str,ordinal:usize,expected_source_parent:Option<&str>,restore_layout:Option<&crate::remote_recycle_transport::RestoreStoredLayout>)->Result<HistoryGroupReceipt>{
  let _trash=self.lease()?;
  let _history=history.map(|h|h.lease()).transpose()?;
  let cap=journal.require_owned_trash_root(&self.proof)?;
  ensure!(cap.scope()==self.scope&&cap.owner()==self.owner,"trash journal authority changed");
  let expected_bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
  let(action,location,old,new,content)=match plan{
   OwnedRecycleLeafPlan::Move{source,target,action}=>{
    let sp=self.parent_for(journal,history,&source)?;
    ensure!(expected_source_parent.is_none_or(|id|id==sp),"bound ordinary source parent changed");
    let actual_target=if let Some(l)=restore_layout{
     ensure!(action==HistoryGroupAction::Restore&&matches!(member,HistoryGroupMember::Current(_))&&l.logical==target
      &&l.scope==self.scope&&l.owner==self.owner&&l.root_id==self.proof.root_id&&l.group_op==op,
      "encoded restore ticket layout differs");
     l.stored.as_str()
    }else{target.as_str()};
    let tp=self.parent_for(journal,history,actual_target)?;
    if let Some(l)=restore_layout{ensure!(tp==l.parent_id,"encoded restore target parent changed")}
    let(old,new,content)=move_exact_leaf_verified_impl(&self.root,&source,actual_target,Some(&sp),&tp,source_id,source_version,expected_bytes,restore_layout.map(|l|l.content_b3),||Ok(()))?;
    if let Some(l)=restore_layout{ensure!(content.digest==::hex::encode(l.content_b3),"restored encoded current B3 differs from durable logical membership")}
    let loc=if action==HistoryGroupAction::Recycle{
     HistoryGroupLocation::Recycled{locator:target,object_id:new.object_id.clone(),object_version:new.object_version.clone()}
    }else{
     HistoryGroupLocation::Restored{relative:target,object_id:new.object_id.clone(),object_version:new.object_version.clone(),stored_bytes:new.stored_bytes}
    };
    (action,loc,old,Some(new),Some(content))
   },
   OwnedRecycleLeafPlan::Purge{source}=>{
    ensure!(source.starts_with(".cloudsync-trash/"),"purge outside owned trash");
    let parent=self.parent_for(journal,history,&source)?;
    let old=delete_exact_leaf(&self.root,&source,&parent,source_id,source_version,expected_bytes)?;
    (HistoryGroupAction::PurgeRecycle,HistoryGroupLocation::PermanentlyAbsent,old,None,None)
   }
  };
  let _=self.lease()?;if let Some(h)=history{let _=h.lease()?;}
  let proof=observation_digest(("owned-trash-leaf-native-v1",self.scope,self.owner,op,ordinal,action,&old,&new,&location,content.as_ref().map(|c|(c.size,c.digest.as_str()))))?;
  Ok(HistoryGroupReceipt{action,source_id:source_id.into(),source_version:source_version.into(),location,proof})
 }
 pub(crate) fn dispatch_owned_member(&self,journal:&HistoryJournal,actual_history:Option<&LocalHistoryTransport>,
 ticket:ArmedHistoryGroupMember,qualification:&QualifiedHistoryGroup,current:Option<&BoundOrdinaryCurrent>)->Result<HistoryGroupReceipt>{
  qualification.require(self.scope,GroupDeleteKind::Recycle)?;
  ensure!(ticket.scope()==self.scope&&ticket.owner()==self.owner&&ticket.owned_trash()==Some(&self.proof),"owned member origin differs");
  if let Some(h)=actual_history{
   ensure!(h.root==self.root&&h.scope==self.scope&&h.owner==self.owner,"actual history scope differs");
   let _=h.lease()?;
  }
  let binding=journal.resume_group_history_authority(ticket.op(),&self.proof.root_id,actual_history.map(|h|&h.proof))?;
  ensure!(binding.history_proof().is_none_or(|p|actual_history.is_some_and(|h|&h.proof==p)),"group history binding changed");
  let mut plan=owned_group_leaf_plan(&ticket)?;
  let mut expected_parent=None;
  if let HistoryGroupMember::Current(v)=ticket.member(){
   if ticket.action()==HistoryGroupAction::Recycle{
    let identity=journal.require_current_ordinary_member(v)?;
    if let Some(bound)=current{
     bound.validate(&identity)?;bound.require_ticket_current(v)?;
     let OwnedRecycleLeafPlan::Move{source,action,..}=&mut plan else{bail!("bound current recycle plan differs")};
     ensure!(*action==HistoryGroupAction::Recycle,"bound current recycle action differs");
     *source=bound.path(source)?.into();expected_parent=Some(bound.parent_id.as_str());
    }else{require_root_relative_current(&identity)?;}
   }else{ensure!(current.is_none(),"single ordinary current binding cannot restore or reactivate");}
  }
  self.perform_owned_leaf(journal,actual_history,plan,ticket.member(),ticket.source_id(),ticket.source_version(),ticket.op(),ticket.ordinal(),expected_parent,ticket.restore_layout())
 }
 pub(crate) fn dispatch_owned_reactivation(&self,journal:&HistoryJournal,history:&LocalHistoryTransport,
 authority:&RecentHistoryAuthority,ticket:ArmedHistoryReactivationMember,qualification:&QualifiedHistoryReactivation)->Result<HistoryGroupReceipt>{
  qualification.require_scope(self.scope)?;journal.require_recent_history_authority(authority)?;
  ensure!(authority.scope()==self.scope&&authority.owner()==self.owner&&authority.trash()==&self.proof&&
   authority.history()==&history.proof&&history.root==self.root&&history.scope==self.scope&&history.owner==self.owner&&
   ticket.scope()==self.scope&&ticket.owner()==self.owner&&ticket.trash()==&self.proof,
   "owned reactivation scope or processor authority changed");
  let plan=owned_reactivation_leaf_plan(&ticket)?;
  self.perform_owned_leaf(journal,Some(history),plan,ticket.member(),ticket.source_id(),ticket.source_version(),ticket.op(),ticket.ordinal(),None,None)
 }
}

use cloudsync_base::remote_recycle::{RecycledGroupOrigin,RecycledGroupRecord,RecycleGroupInventory,RecycleAdvertisement};
use cloudsync_base::remote_history::{HistoryGroupRestorePlan,ReactivateHistoryPlan};
use crate::remote_recycle_transport::{GroupMutationTransport,RecycleTransport,RecycledObject,owned_recycle_inventory};

impl LocalOwnedTrashTransport {
 fn census_leaves(&self,journal:&HistoryJournal)->Result<Vec<HistoryObjectReceipt>>{
  self.census_leaves_readonly(&journal.read_view())
 }
 fn census_leaves_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>)->Result<Vec<HistoryObjectReceipt>>{
  let _root=self.lease()?;
  fn walk(t:&LocalOwnedTrashTransport,j:&crate::remote_history_journal::HistoryReadView<'_>,inside:&str,depth:usize,seen:&mut usize,out:&mut Vec<HistoryObjectReceipt>,path_buf:&mut Vec<u16>)->Result<()>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY,FILE_ATTRIBUTE_REPARSE_POINT};
   ensure!(depth<=128,"trash census depth exceeds bound");
   let prefix=LocalOwnedNamespace::Trash.directory();
   let relative=if inside.is_empty(){prefix.to_owned()}else{format!("{prefix}/{inside}")};
   let expected=t.verify_directory_readonly(j,inside)?;
   let(folder,_parents)=direct_local_path_lease(&t.root,&relative)?.context("trash census ancestor unavailable")?;
   let held=cloudsync_base::model::ordinary_directory_lease(&folder)?;
   ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&held)?==expected,"trash census directory changed");
   let canonical_prefix=canonical_parent_prefix_utf16(&folder)?;
   let mut iter=BatchDirIter::new();
   while let Some((leaf,leaf_utf16,attrs))=iter.next_entry(&held)?{
    if inside.is_empty()&&leaf==LocalOwnedNamespace::Trash.marker(){continue}
    ensure!(attrs&FILE_ATTRIBUTE_REPARSE_POINT==0,"trash census encountered reparse point");
    *seen=seen.checked_add(1).context("trash count overflow")?;ensure!(*seen<=MAX_HISTORY_ENTRIES,"trash census limit");
    let child=if inside.is_empty(){leaf}else{format!("{inside}/{leaf}")};
    let full=format!("{prefix}/{child}");
    if attrs&FILE_ATTRIBUTE_DIRECTORY!=0{walk(t,j,&child,depth+1,seen,out,path_buf)?;}
    else{
     ensure!(!inside.is_empty(),"trash leaf lacks owned group directory");
     ensure!(attrs&(0x1000|0x40000|0x400000)==0,"trash census encountered nonlocal placeholder");
     let record=observe_leaf_in_held_parent(&held,&canonical_prefix,&leaf_utf16,&full,path_buf)?;
     out.push(record);
    }
   }
   ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&held)?==expected
    &&cloudsync_base::model::ordinary_directory_full_identity(&folder)?==expected,"trash directory replaced during census");
   Ok(())
  }
  let mut path_buf=Vec::with_capacity(32768);
  let mut read=||->Result<Vec<HistoryObjectReceipt>>{let mut rows=Vec::new();let mut seen=0;walk(self,journal,"",0,&mut seen,&mut rows,&mut path_buf)?;rows.sort_by(|a,b|a.relative.cmp(&b.relative));Ok(rows)};
  let first=read()?;let second=read()?;ensure!(first==second,"trash census changed");let _=self.lease()?;Ok(second)
 }
}

/// Scoped adapter for ordinary stored leaves only. Driver advertises its true
/// capabilities; this wrapper never chooses a recycle strategy or grants a
/// qualification. A configured logical transform needs its shared decoder;
/// no generic raw-byte preview is exposed as logical plaintext.
pub struct LocalOwnedRecycleAdapter{
 trash:LocalOwnedTrashTransport,history:Option<LocalHistoryTransport>,advertisement:RecycleAdvertisement,current:Option<BoundOrdinaryCurrent>,destination:Option<BoundOrdinaryDestination>,
}
impl LocalOwnedRecycleAdapter{
 pub fn open(store:&Store,journal:&HistoryJournal,authority:&OwnedTrashAuthority,history_proof:Option<&ScopeProof>)->Result<Self>{
  Self::open_readonly(store,&journal.read_view(),authority,history_proof)
 }
 pub fn open_readonly(store:&Store,journal:&crate::remote_history_journal::HistoryReadView<'_>,authority:&OwnedTrashAuthority,history_proof:Option<&ScopeProof>)->Result<Self>{
  let trash=LocalOwnedTrashTransport::open_readonly(store,journal,authority)?;
  let history=history_proof.map(|p|LocalHistoryTransport::open_readonly(store,journal,p,authority.scope(),authority.owner())).transpose()?;
  if let Some(h)=&history{ensure!(h.proof.root_id==trash.proof.root_id,"local history/trash scope differs");}
  Ok(Self{trash,history,advertisement:store.recycle_advertisement(),current:None,destination:None})
 }
 pub fn with_current(mut self,current:BoundOrdinaryCurrent)->Result<Self>{
  ensure!(self.destination.is_none()&&current.root_id==self.trash.proof.root_id&&current.identity.scope==self.trash.scope&&current.identity.owner==self.trash.owner,"bound recycle current owner differs");
  self.current=Some(current);Ok(self)
 }
 pub fn with_destination(mut self,dest:BoundOrdinaryDestination)->Result<Self>{
  ensure!(self.current.is_none()&&dest.root_id==self.trash.proof.root_id&&dest.identity.scope==self.trash.scope&&dest.identity.owner==self.trash.owner,"recent recycle destination owner differs");
  self.destination=Some(dest);Ok(self)
 }
 /// Before group arm, ensure only exact owned generated parent directories.
 /// Each native directory create has its own durable single-use ticket.
 pub fn prepare_group_leaf_parents(&self,journal:&mut HistoryJournal,plan:&cloudsync_base::remote_history::HistoryDeleteGroup,op:&str,cap:&QualifiedHistoryGroup)->Result<()>{
  cap.require(self.scope(),GroupDeleteKind::Recycle)?;
  ensure!(plan.scope==self.scope()&&plan.owner==self.owner()&&plan.kind==GroupDeleteKind::Recycle,"recycle parent plan differs");
  let mut parents=std::collections::BTreeSet::new();
  for member in &plan.members{
   let kind=match member{HistoryGroupMember::Current(_)=>cloudsync_base::remote_recycle::RecycleMemberKind::Current,HistoryGroupMember::Archived(_)=>cloudsync_base::remote_recycle::RecycleMemberKind::History};
   let target=cloudsync_base::remote_recycle::recycle_group_member_path(op,kind,member.relative())?;
   let tail=target.strip_prefix(".cloudsync-trash/").context("owned group path")?;
   let (parent,_)=tail.rsplit_once('/').context("owned group leaf parent")?;
   let mut prefix=String::new();
   for part in parent.split('/'){if !prefix.is_empty(){prefix.push('/')}prefix.push_str(part);parents.insert(prefix.clone());}
  }
  for relative in parents{
   if let Some((parent,absence))=self.trash.observe_fresh_directory(journal,&relative)?{
    journal.reserve_trash_directory(&self.trash.proof,&relative,&parent,absence)?;
    let ticket=journal.arm_trash_directory_create(&self.trash.proof,&relative,&parent)?;
    let(id,proof)=self.trash.create_owned_directory(journal,&ticket)?;
    journal.verify_created_trash_directory(&self.trash.proof,ticket,&id,proof)?;
   }else{
    self.trash.verify_directory(journal,&relative)?;
   }
  }
  Ok(())
 }
 fn current_records(&self,journal:&HistoryJournal)->Result<(u64,Vec<RecycledGroupRecord>)>{
  let _trash=self.trash.lease()?;let _history=self.history.as_ref().map(|h|h.lease()).transpose()?;
  journal.recycle_group_metadata_census(&self.trash.proof.root_id,self.history.as_ref().map(|h|&h.proof),RecycledGroupOrigin::Managed)
 }
 fn current_records_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>)->Result<(u64,Vec<RecycledGroupRecord>)>{
  let _trash=self.trash.lease()?;let _history=self.history.as_ref().map(|h|h.lease()).transpose()?;
  journal.recycle_group_metadata_census(&self.trash.proof.root_id,self.history.as_ref().map(|h|&h.proof),RecycledGroupOrigin::Managed)
 }
 pub fn census_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>)->Result<RecycleGroupInventory>{
  ensure!(journal.scope()==self.scope()&&journal.owner()==self.owner(),"readonly recycle scope differs");
  let before=self.current_records_readonly(journal)?;
  let actual=self.trash.census_leaves_readonly(journal)?;
  let after=self.current_records_readonly(journal)?;
  ensure!(before==after,"trash metadata changed during physical census");
  let inventory=owned_recycle_inventory(self.scope(),self.owner(),after.0,after.1,actual)?;
  inventory.require_binding(self.scope(),self.owner(),RecycledGroupOrigin::Managed)?;
  Ok(inventory)
 }
 fn plan_archive_parents(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<Option<crate::remote_recycle_transport::RestoreArchiveParents>>{
  self.plan_archive_parents_readonly(&journal.read_view(),record,plan)
 }
 fn plan_archive_parents_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<Option<crate::remote_recycle_transport::RestoreArchiveParents>>{
  if plan.target_relatives.len()==1{return Ok(None)}
  let history=self.history.as_ref().context("restore archive actual root absent")?;
  let _lease=history.lease()?;
  let first=plan.target_relatives.first().context("restore archive target absent")?;
  let parent=first.strip_prefix(".cloudsync-history/").context("restore archive target scope")?.rsplit_once('/').map_or("",|(p,_)|p);
  ensure!(plan.target_relatives[..plan.target_relatives.len()-1].iter().all(|v|
   v.strip_prefix(".cloudsync-history/").map(|t|t.rsplit_once('/').map_or("",|(p,_)|p))==Some(parent)),
   "restore archives target more than one parent");
  if parent.is_empty(){return Ok(None)}
  let mut prefix=String::new();let mut missing=Vec::new();let mut first_parent=None;
  for segment in parent.split('/'){
   if !prefix.is_empty(){prefix.push('/')}prefix.push_str(segment);
   if !missing.is_empty(){missing.push(prefix.clone());continue}
   if let Some(id)=history.observe_fresh_directory_readonly(journal,&prefix)?{
    first_parent=Some(id);missing.push(prefix.clone());
   }else{
    // Existing object is not automatically an owned directory. Require
    // actual exact native ID and previous durable directory creation proof.
    history.verify_directory_readonly(journal,&prefix)?;
   }
  }
  let Some(first_parent_id)=first_parent else{return Ok(None)};
  let parents=crate::remote_recycle_transport::RestoreArchiveParents{scope:self.scope(),owner:self.owner(),group_op:record.group_op.clone(),
   history_root_id:history.proof.history_folder_id.clone(),first_parent_id,missing};
  parents.validate(self.scope(),self.owner(),&record.group_op,&history.proof,plan)?;
  Ok(Some(parents))
 }
 fn recheck_planned_archive_absence(&self,journal:&HistoryJournal,planned:&crate::remote_recycle_transport::RestoreArchiveParents)->Result<()>{
  self.recheck_planned_archive_absence_readonly(&journal.read_view(),planned)
 }
 fn recheck_planned_archive_absence_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,planned:&crate::remote_recycle_transport::RestoreArchiveParents)->Result<()>{
  let history=self.history.as_ref().context("planned restore history absent")?;
  let first=planned.missing.first().context("planned first archive directory absent")?;
  ensure!(history.observe_fresh_directory_readonly(journal,first)?.as_ref()==Some(&planned.first_parent_id),"planned actual archive first absence/parent changed");Ok(())
 }
 fn observe_target_pairs(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,targets:&[String],encoded_current:Option<&str>,
  planned:Option<&crate::remote_recycle_transport::RestoreArchiveParents>)->Result<Vec<(HistoryObjectReceipt,String,String,Option<String>)>>{
  self.observe_target_pairs_readonly(&journal.read_view(),record,targets,encoded_current,planned)
 }
 fn observe_target_pairs_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,record:&RecycledGroupRecord,targets:&[String],encoded_current:Option<&str>,
  planned:Option<&crate::remote_recycle_transport::RestoreArchiveParents>)->Result<Vec<(HistoryObjectReceipt,String,String,Option<String>)>>{
  ensure!(record.plan.members.len()==record.receipts.len()&&targets.len()==record.receipts.len(),"restore member/target count differs");
  let _trash=self.trash.lease()?;let _history=self.history.as_ref().map(|h|h.lease()).transpose()?;
  let mut observed=Vec::new();
  if let Some(planned)=planned{self.recheck_planned_archive_absence_readonly(journal,planned)?;}
  for((member,old),target)in record.plan.members.iter().zip(&record.receipts).zip(targets){
   let HistoryGroupLocation::Recycled{locator,object_id,object_version}=&old.location else{bail!("restore locator absent")};
   let kind=match member{HistoryGroupMember::Current(_)=>cloudsync_base::remote_recycle::RecycleMemberKind::Current,
    HistoryGroupMember::Archived(_)=>cloudsync_base::remote_recycle::RecycleMemberKind::History};
   ensure!(*locator==cloudsync_base::remote_recycle::recycle_group_member_path(&record.group_op,kind,member.relative())?,
    "restore source is not the exact owned group locator");

   let sp=self.trash.parent_for_readonly(journal,self.history.as_ref(),locator)?;
   let physical_target=if matches!(member,HistoryGroupMember::Current(_)){encoded_current.unwrap_or(target.as_str())}else{target.as_str()};
   let(source,sp_handles)=direct_local_path_lease(&self.trash.root,locator)?.context("restore source parent absent")?;
   ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(sp_handles.last().context("restore source parent")?)?==sp,"restore source parent changed");
   let(target_lease,tp)=if let(Some(planned),HistoryGroupMember::Archived(_))=(planned,member){
    // No fabricated parent handle/ID for uncreated descendants. The actual
    // absent first ancestor proves these exact target leaves are absent.
    let dir=physical_target.strip_prefix(".cloudsync-history/").and_then(|t|t.rsplit_once('/').map(|(p,_)|p)).context("planned archive target scope")?;
    ensure!(planned.missing.last().is_some_and(|p|dir==p),"planned archive target parent differs");
    (None,None)
   }else{
    let tp=self.trash.parent_for_readonly(journal,self.history.as_ref(),physical_target)?;
    let(destination,tp_handles)=direct_local_path_lease(&self.trash.root,physical_target)?.context("restore target parent absent")?;
    ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(tp_handles.last().context("restore target parent")?)?==tp&&absent(&destination)?,"restore target occupied or parent changed");
    (Some((destination,tp_handles)),Some(tp))
   };
   let file=open_observe(&source)?;let fresh=receipt(&file,locator)?;
   let bytes=match member{HistoryGroupMember::Current(v)=>v.stored_bytes,HistoryGroupMember::Archived(v)=>v.stored_bytes};
   ensure!(&fresh.object_id==object_id&&&fresh.object_version==object_version&&bytes.is_none_or(|n|fresh.stored_bytes==Some(n))&&receipt(&file,locator)?==fresh,"restore predecessor changed");
   if let Some((destination,_pins))=&target_lease{ensure!(absent(destination)?,"restore target occupied during observation");}
   observed.push((fresh,physical_target.into(),sp,tp));
  }
  if let Some(planned)=planned{self.recheck_planned_archive_absence_readonly(journal,planned)?;}
  let _=self.trash.lease()?;if let Some(h)=&self.history{let _=h.lease()?;}
  Ok(observed)
 }
}
impl GroupMutationTransport for LocalOwnedRecycleAdapter{
 fn scope(&self)->[u8;32]{self.trash.scope}
 fn owner(&self)->[u8;32]{self.trash.owner}
 fn root_id(&self)->&str{&self.trash.proof.root_id}
 fn validate_current_layout(&self,identity:&crate::remote_history_logical_identity::LogicalIdentity)->Result<()>{
  match &self.current{Some(current)=>current.validate(identity),None=>require_root_relative_current(identity)}
 }
 fn mutate_group_member(&self,journal:&HistoryJournal,ticket:ArmedHistoryGroupMember,qualification:&QualifiedHistoryGroup)->Result<HistoryGroupReceipt>{
  self.trash.dispatch_owned_member(journal,self.history.as_ref(),ticket,qualification,self.current.as_ref())
 }
}
impl RecycleTransport for LocalOwnedRecycleAdapter{
 fn origin(&self)->RecycledGroupOrigin{RecycledGroupOrigin::Managed}
 fn history_proof(&self)->Option<&ScopeProof>{self.history.as_ref().map(|h|&h.proof)}
 fn advertisement(&self)->RecycleAdvertisement{self.advertisement}
 fn census(&self,journal:&HistoryJournal)->Result<RecycleGroupInventory>{
  let before=self.current_records(journal)?;
  let actual=self.trash.census_leaves(journal)?;
  let after=self.current_records(journal)?;
  ensure!(before==after,"trash metadata changed during physical census");
  owned_recycle_inventory(self.scope(),self.owner(),after.0,after.1,actual)
 }
 fn restore_preflight(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<[u8;32]>{
  Ok(self.restore_preparation(journal,record,plan)?.preview)
 }
 fn restore_preflight_bound(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<([u8;32],Option<crate::remote_recycle_transport::RestoreStoredLayout>)>{
  let actual=self.restore_preparation(journal,record,plan)?;
  ensure!(actual.parents.is_none(),"restore archive parent creation not yet confirmed");
  Ok((actual.preview,actual.layout))
 }
 fn restore_preparation(&self,journal:&HistoryJournal,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<crate::remote_recycle_transport::RestorePreparation>{
  self.restore_preparation_readonly(&journal.read_view(),record,plan)
 }
 fn observe_restore_archive_parent(&self,journal:&HistoryJournal,relative:&str)->Result<Option<String>>{
  self.history.as_ref().context("actual restore archive owner absent")?.observe_fresh_directory(journal,relative)
 }
 fn create_restore_archive_parent(&self,journal:&HistoryJournal,ticket:&HistoryDirectoryReservation)->Result<String>{
  self.history.as_ref().context("actual restore archive owner absent")?.create_owned_directory(journal,ticket)
 }
 fn reactivate_preflight(&self,journal:&HistoryJournal,authority:&RecentHistoryAuthority,record:&RecycledGroupRecord,plan:&ReactivateHistoryPlan)->Result<[u8;32]>{
  ensure!(self.current.is_none(),"single bound current reactivation not qualified");
  journal.require_recent_history_authority(authority)?;
  let history=self.history.as_ref().context("reactivation history actual owner absent")?;
  ensure!(authority.scope()==self.scope()&&authority.owner()==self.owner()&&authority.trash()==&self.trash.proof&&authority.history()==&history.proof&&
   plan.scope==self.scope()&&plan.owner==self.owner()&&plan.logical_id==record.plan.logical_id&&plan.group_op==record.group_op,
   "reactivation owner/plan differs");
  ensure!(record.origin==RecycledGroupOrigin::Managed&&record.plan.scope==self.scope()&&record.plan.owner==self.owner(),"reactivation group owner changed");
  ensure!(record.plan.members.len()==plan.target_relatives.len(),"reactivation target count differs");
  for(member,target)in record.plan.members.iter().zip(&plan.target_relatives){
   let expected=match member{HistoryGroupMember::Archived(v)=>v.archive_relative.clone(),
    HistoryGroupMember::Current(v)=>{ensure!(v.relative.to_lowercase()==plan.new_current_relative.to_lowercase(),"reactivation current path differs");archive_path(&v.relative,plan.new_archive_unix_ms)?}};
   ensure!(&expected==target,"reactivation archive target differs");
  }
  let observed=self.observe_target_pairs(journal,record,&plan.target_relatives,None,None)?;
  let _=archive_path(&plan.new_current_relative,0)?;
  let(parent_path,stored,parent)=if let Some(dest)=&self.destination{
   dest.require_plan(plan)?;
   (dest.verify_parent(&self.trash.root,&plan.new_current_relative)?,dest.stored.clone(),dest.parent_id.clone())
  }else{
   let(path,handles)=direct_local_path_lease(&self.trash.root,&plan.new_current_relative)?.context("new current ancestor absent")?;
   let parent=cloudsync_base::model::ordinary_directory_full_identity_handle(handles.last().context("new current held parent")?)?;
   (path,plan.new_current_relative.clone(),parent)
  };
  ensure!(absent(&parent_path)?,"new current destination occupied");
  let _=self.trash.lease()?;let _=history.lease()?;
  observation_digest(("owned-reactivate-targets-v1",self.scope(),self.owner(),&self.trash.proof,&history.proof,plan,observed,stored,parent))
 }
 fn preview_range(&self,_item:&RecycledObject,_offset:u64,_length:u64,_out:&mut dyn Write)->Result<u64>{
  bail!("logical recycle preview needs a qualified shared logical decoder")
 }
 fn reactivate_member(&self,journal:&HistoryJournal,authority:&RecentHistoryAuthority,ticket:ArmedHistoryReactivationMember,qualification:&QualifiedHistoryReactivation)->Result<HistoryGroupReceipt>{
  self.trash.dispatch_owned_reactivation(journal,self.history.as_ref().context("owned history missing")?,authority,ticket,qualification)
 }
}

use crate::remote_history_journal::GroupHistoryAuthority;
/// Local permanent-only group adapter. No creation or access of a recycle
/// root, and no fabricated recycle origin/inventory capability.
pub(crate) struct LocalPermanentGroupAdapter{
 root:PathBuf,root_id:String,scope:[u8;32],owner:[u8;32],history:Option<LocalHistoryTransport>,
}
impl LocalPermanentGroupAdapter{
 pub(crate) fn open(store:&Store,journal:&HistoryJournal,authority:&GroupHistoryAuthority)->Result<Self>{
  journal.require_group_binding(authority)?;
  let root=root_for(store)?;
  let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
  ensure!(root_id==authority.root_id(),"permanent group actual root changed");
  let history=authority.history_proof().map(|proof|LocalHistoryTransport::open(store,journal,proof,authority.scope(),authority.owner())).transpose()?;
  if history.is_none(){ensure!(observe_fresh_root(store)?.as_deref()==Some(root_id.as_str()),"history absence unconfirmed");}
  Ok(Self{root,root_id,scope:authority.scope(),owner:authority.owner(),history})
 }
}
impl GroupMutationTransport for LocalPermanentGroupAdapter{
 fn scope(&self)->[u8;32]{self.scope}
 fn owner(&self)->[u8;32]{self.owner}
 fn root_id(&self)->&str{&self.root_id}
 fn mutate_group_member(&self,journal:&HistoryJournal,ticket:ArmedHistoryGroupMember,qualification:&QualifiedHistoryGroup)->Result<HistoryGroupReceipt>{
  qualification.require(self.scope,GroupDeleteKind::Permanent)?;
  ensure!(ticket.scope()==self.scope&&ticket.owner()==self.owner&&ticket.action()==HistoryGroupAction::PermanentDelete&&
   ticket.owned_trash().is_none()&&ticket.recycle_locator().is_none(),"permanent group ticket differs");
  let root=cloudsync_base::model::ordinary_directory_lease(&self.root)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&root)?==self.root_id,"permanent group actual root changed");
  let _history_lease=self.history.as_ref().map(|h|h.lease()).transpose()?;
  let applicable=journal.resume_group_history_authority(ticket.op(),&self.root_id,self.history.as_ref().map(|h|&h.proof))?;
  let relative=ticket.member().relative();
  let(parent,bytes)=match ticket.member(){
   HistoryGroupMember::Archived(v)=>{
    let history=self.history.as_ref().context("permanent archived member lacks owned history root")?;
    ensure!(applicable.history_proof()==Some(&history.proof),"permanent archive authority changed");
    let _=history.archive_path(relative)?;
    (history.verify_archive_parent(journal,relative)?,v.stored_bytes)
   }
   HistoryGroupMember::Current(v)=>{
    let _=archive_path(relative,0)?;
    if applicable.history_proof().is_none(){
     let(path,_parents)=direct_local_path_lease(&self.root,HISTORY_ROOT)?.context("history absence parent missing")?;
     ensure!(absent(&path)?,"unexpected history root during current-only permanent group");
    }
    let(_,parents)=direct_local_path_lease(&self.root,relative)?.context("permanent current parent missing")?;
    (cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("permanent current held parent")?)?,v.stored_bytes)
   }
  };
  let old=delete_exact_leaf(&self.root,relative,&parent,ticket.source_id(),ticket.source_version(),bytes)?;
  let proof=observation_digest(("native-permanent-group-leaf-v1",self.scope,self.owner,ticket.op(),ticket.ordinal(),&old))?;
  Ok(HistoryGroupReceipt{action:HistoryGroupAction::PermanentDelete,source_id:old.object_id,source_version:old.object_version,
   location:HistoryGroupLocation::PermanentlyAbsent,proof})
 }
}

/// Read-only scope classification from the actual Direct worker's opaque
/// retained-owner observation. No writable journal activation, no inferred
/// native recycling capability, no stored-leaf layout permission.
pub struct DirectLocalManagementRoots{
 scope:[u8;32],owner:[u8;32],root_id:String,history:Option<ScopeProof>,trash:Option<TrashRootProof>,
}
impl DirectLocalManagementRoots{
 pub(crate) fn scope(&self)->[u8;32]{self.scope}
 pub(crate) fn owner(&self)->[u8;32]{self.owner}
 pub(crate) fn root_id(&self)->&str{&self.root_id}
 pub fn history(&self)->Option<&ScopeProof>{self.history.as_ref()}
 pub fn trash(&self)->Option<&TrashRootProof>{self.trash.as_ref()}
}
pub(crate) fn inspect_direct_local_management_roots(
 observed:&DirectRemoteManagementOwner<'_>,
)->Result<DirectLocalManagementRoots>{
 inspect_direct_local_management_roots_inner(observed,false)
}
fn inspect_direct_local_management_roots_inner(observed:&DirectRemoteManagementOwner<'_>,runtime:bool)->Result<DirectLocalManagementRoots>{
 let store=observed.store();
 ensure!(observed.config().backend=="local","actual Direct storage is not Local");
 let configured=PathBuf::from(observed.config().options.get("root").context("Direct Local configured root absent")?);
 ensure!(configured.is_absolute(),"Direct Local root is not absolute");
 // Reject an unexpected directory link before canonicalization. The existing
 // Store is canonical, but changing the configured lexical path must not
 // silently retain authorization for another physical root.
 use std::os::windows::fs::MetadataExt;
 for p in configured.ancestors(){
  let m=fs::symlink_metadata(p)?;
  ensure!(m.is_dir()&&m.file_attributes()&0x400==0,"Direct Local configured ancestry is not ordinary");
 }
 let root=root_for(store)?;
 ensure!(configured.canonicalize()?==root,"Direct Local Store root differs from configured destination");
 let root_handle=cloudsync_base::model::ordinary_directory_lease(&root)?;
 let root_id=cloudsync_base::model::ordinary_directory_full_identity_handle(&root_handle)?;
 let(scope,owner)=observed.verified().remote_management_binding_keys(observed.destination(),&root_id,observed.config_scope())?;
 // Existing opaque Direct observation already verified its actual epoch and
 // owner marker. No second owner-marker read here. Read existing state.db
 // through the common noncreating authorized live-or-checkpointed inspector.
 let persisted=crate::workspace_policy_state::with_owned_state_scope(observed.workspace(),|dir,state_scope|{
  let(_,roots)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,state_scope,|tx,_|{
   if runtime{crate::remote_history_journal::inspect_runtime_persisted_management_roots(tx,scope,owner)}else{crate::remote_history_journal::inspect_persisted_management_roots(tx,scope,owner)}
  })?;
  Ok(roots)
 })?;
 let history=if let Some(proof)=persisted.history{
  let(native,_lease)=inspect_namespace_marker(LocalOwnedNamespace::History,&root,scope,owner,None)?;
  let actual=native.into_history();
  ensure!(actual==proof&&actual.root_id==root_id,"actual Direct history owned marker/root differs");Some(actual)
 }else{
  let(path,_parents)=direct_local_path_lease(&root,HISTORY_ROOT)?.context("Direct history absence ancestor missing")?;
  ensure!(absent(&path)?,"unregistered existing Direct history namespace");None
 };
 let trash=if let Some(proof)=persisted.trash{
  let(native,_lease)=inspect_namespace_marker(LocalOwnedNamespace::Trash,&root,scope,owner,None)?;
  let actual=trash_receipt(native);
  ensure!(actual==proof&&actual.root_id==root_id,"actual Direct trash owned marker/root differs");Some(actual)
 }else{
  let(path,_parents)=direct_local_path_lease(&root,LocalOwnedNamespace::Trash.directory())?.context("Direct trash absence ancestor missing")?;
  ensure!(absent(&path)?,"unregistered existing Direct trash namespace");None
 };
 ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&root_handle)?==root_id,"Direct Local remote root changed");
 Ok(DirectLocalManagementRoots{scope,owner,root_id,history,trash})
}

/// Read-only local probe target binding. Retain the qualified ordinary
/// parent chain and actual internal marker read handle for a queued explicit
/// confirmation/measurement. No user-data source lock or remote mutation.
pub struct DirectLocalProbeReadiness{
 roots:DirectLocalManagementRoots,control_parent_id:String,proof:[u8;32],
 _parents:Vec<File>,_marker:File,
}
impl DirectLocalProbeReadiness{
 pub fn roots(&self)->&DirectLocalManagementRoots{&self.roots}
 pub fn scope(&self)->[u8;32]{self.roots.scope}
 pub fn owner(&self)->[u8;32]{self.roots.owner}
 pub fn root_id(&self)->&str{&self.roots.root_id}
 pub fn control_parent(&self)->&str{".cloudsync-direct"}
 pub fn control_parent_id(&self)->&str{&self.control_parent_id}
 pub fn binding_proof(&self)->[u8;32]{self.proof}
}
pub(crate) fn inspect_direct_local_probe_readiness(observed:&DirectRemoteManagementOwner<'_>)->Result<DirectLocalProbeReadiness>{
 inspect_direct_local_probe_readiness_inner(observed,false)
}
/// Existing active owner recovery only. Returned handle scope is read-only,
/// and does not permit dispatch until common pending projection gate passes.
pub fn inspect_direct_local_runtime_readiness(observed:&DirectRemoteManagementOwner<'_>)->Result<DirectLocalProbeReadiness>{
 inspect_direct_local_probe_readiness_inner(observed,true)
}
fn inspect_direct_local_probe_readiness_inner(observed:&DirectRemoteManagementOwner<'_>,runtime:bool)->Result<DirectLocalProbeReadiness>{
 let roots=inspect_direct_local_management_roots_inner(observed,runtime)?;
 let root=root_for(observed.store())?;
 const MARKER_PATH:&str=".cloudsync-direct/owner.json";
 let(path,parents)=direct_local_path_lease(&root,MARKER_PATH)?.context("Direct control parent absent")?;
 let control_parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("Direct control parent handle")?)?;
 // The marker is internal control metadata, not user payload. A short
 // read-only handle denies marker writes/deletion while exact owner readback
 // and the queued confirmed probe use the same parent lease.
 let mut marker=OpenOptions::new().access_mode(FILE_GENERIC_READ).share_mode(FILE_SHARE_READ)
  .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
 security::locked_path_matches(&marker,&path)?;
 let before=receipt(&marker,MARKER_PATH)?;
 let expected=observed.owner_marker();
 ensure!(!expected.is_empty()&&expected.len()<=4096&&before.stored_bytes==Some(expected.len() as u64),"Direct marker extent differs");
 let mut actual=Vec::with_capacity(expected.len());
 (&mut marker).take(expected.len() as u64+1).read_to_end(&mut actual)?;
 ensure!(actual==expected&&observed.store().direct_owner_marker_matches(MARKER_PATH,expected)?,"actual Direct marker differs under held parent");
 ensure!(receipt(&marker,MARKER_PATH)?==before,"Direct marker generation changed");security::locked_path_matches(&marker,&path)?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity(&root)?==roots.root_id,"Direct actual probe root changed");
 let proof=observation_digest(("CS/direct-owned-capability-target/v1",roots.scope,roots.owner,&roots.root_id,&control_parent_id,&before,
  *blake3::hash(expected).as_bytes(),&roots.history,&roots.trash))?;
 Ok(DirectLocalProbeReadiness{roots,control_parent_id,proof,_parents:parents,_marker:marker})
}
/// Ordinary Direct Local membership proof. Read an exact already committed
/// physical file once, into a bounded hash, not another file. No workflow,
/// layout inference, native capability enrollment, or destructive authority.
fn qualify_local_plain_member(root:&Path,root_id:&str,scope:[u8;32],owner:[u8;32],
 baseline:&OrdinaryStoredBaseline)->Result<OrdinaryStoredMember>{
 let(path,parents)=direct_local_path_lease(root,baseline.stored_relative())?.context("ordinary stored object parent absent")?;
 let root_index=root.ancestors().count().checked_sub(1).context("ordinary stored root ancestor")?;
 let root_handle=parents.get(root_index).context("ordinary stored object's actual root not held")?;
 ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(root_handle)?==root_id,"ordinary stored root changed");
 let mut file=open_observe(&path)?;
 let before=receipt(&file,baseline.stored_relative())?;
 let m=file.metadata()?;
 let actual_stamp=cloudsync_store::remote_store::Stat{file:m.is_file(),size:m.len(),
  modified:m.modified().ok().and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t|t.as_nanos().to_string())};
 ensure!(before.object_id==baseline.physical_id()&&before.stored_bytes==Some(baseline.logical_bytes())&&
  &actual_stamp==baseline.stamp(),"ordinary stored predecessor native identity or committed stamp changed");
 let content=cloudsync_base::ordinary_file::copy_checked(&mut file,&mut std::io::sink(),baseline.logical_bytes())?;
 let after=receipt(&file,baseline.stored_relative())?;
 security::locked_path_matches(&file,&path)?;
 ensure!(before==after,"ordinary stored object changed during content observation");
 OrdinaryStoredMember::from_actual_plain(scope,owner,root_id,baseline,&after,&content)
}
/// This is intentionally queued-owner-only. The root observation must have
/// been obtained from the same exact opaque Direct owner. An ordinary
/// membership does not supply a logical group ID, or permit move/delete.
pub fn inspect_direct_local_ordinary_member(observed:&DirectRemoteManagementOwner<'_>,
 roots:&DirectLocalManagementRoots,logical:&str)->Result<OrdinaryStoredMember>{
 let root=root_for(observed.store())?;
 let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
 let(scope,owner)=observed.verified().remote_management_binding_keys(observed.destination(),&root_id,observed.config_scope())?;
 ensure!(root_id==roots.root_id&&scope==roots.scope&&owner==roots.owner,"ordinary membership owner/root observation differs");
 let baseline=observed.ordinary_plain_baseline(logical)?;
 qualify_local_plain_member(&root,&root_id,scope,owner,&baseline)
}
#[cfg(test)]
#[path="local_retained_history_fixture.rs"] mod local_retained_history_fixture;

#[cfg(test)]
#[path="local_owned_history_purge_fixture.rs"] mod local_owned_history_purge_fixture;

#[cfg(test)]
#[path="local_history_page_scale_fixture.rs"] mod local_history_page_scale_fixture;

#[cfg(test)]
#[path="local_owned_purge_fixture.rs"] mod local_owned_purge_fixture;
/// Single current ordinary member. Construct only from actual held B3 and
/// persisted exact committed identity; this is not a group policy or grant.
#[derive(Clone)]
pub struct BoundOrdinaryCurrent{
 identity:crate::remote_history_logical_identity::LogicalIdentity,
 root_id:String,parent_id:String,stored:String,
}
impl BoundOrdinaryCurrent{
 pub fn qualify(store:&Store,journal:&HistoryJournal,actual:&OrdinaryStoredMember)->Result<Self>{
  let identity=journal.reobserve_committed_ordinary_identity(actual)?.context("ordinary member lacks durable logical identity")?;
  // Keep original durable publication proof and sequence. validate compares
  // the complete row again at dispatch; no new proof can replace it.
  let root=root_for(store)?;ensure!(cloudsync_base::model::ordinary_directory_full_identity(&root)?==actual.root_id(),"current ordinary root differs");
  let(path,parents)=direct_local_path_lease(&root,actual.stored_relative())?.context("ordinary current parent absent")?;
  let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("ordinary current held parent")?)?;
  let file=open_observe(&path)?;let r=receipt(&file,actual.stored_relative())?;
  ensure!(r.object_id==actual.object_id()&&r.object_version==actual.object_version()&&r.stored_bytes==Some(actual.stored_bytes()),"ordinary current physical receipt changed");
  Ok(Self{identity,root_id:actual.root_id().into(),parent_id,stored:actual.stored_relative().into()})
 }
 pub fn recheck(&self,store:&Store)->Result<()>{
  let root=root_for(store)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity(&root)?==self.root_id,"bound current remote root changed");
  let(path,parents)=direct_local_path_lease(&root,&self.stored)?.context("bound current ancestor absent")?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("bound current parent")?)?==self.parent_id,"bound current parent changed");
  let file=open_observe(&path)?;let actual=receipt(&file,&self.stored)?;let expected=self.current();
  ensure!(actual.object_id==expected.object_id&&actual.object_version==expected.object_version&&actual.stored_bytes==expected.stored_bytes,"bound current remote version changed");
  Ok(())
 }
 pub fn current(&self)->cloudsync_base::remote_history::CurrentFileVersion{
  let crate::remote_history_logical_identity::StoredMember::Ordinary{object_id,object_version,stored_bytes,..}=&self.identity.member.stored else{unreachable!("bound ordinary member")};
  cloudsync_base::remote_history::CurrentFileVersion{logical_id:self.identity.logical_id,relative:self.identity.member.logical_relative.clone(),object_id:object_id.clone(),object_version:object_version.clone(),stored_bytes:Some(*stored_bytes)}
 }
 fn validate(&self,identity:&crate::remote_history_logical_identity::LogicalIdentity)->Result<()>{
  ensure!(&self.identity==identity,"bound current identity changed");Ok(())
 }
 fn path<'a>(&'a self,logical:&str)->Result<&'a str>{
  ensure!(logical==self.identity.member.logical_relative,"bound current logical path differs");Ok(&self.stored)
 }
 fn require_ticket_current(&self,v:&cloudsync_base::remote_history::CurrentFileVersion)->Result<()>{
  ensure!(self.current()==*v,"armed ordinary current differs");Ok(())
 }
}
/// Current destination for an actual recent CS-owned recycled logical
/// identity. Its live stored leaf is absent; unlike BoundOrdinaryCurrent it
/// never supplies a predecessor move/delete authority.
#[derive(Clone)]
pub struct BoundOrdinaryDestination{
 identity:crate::remote_history_logical_identity::LogicalIdentity,
 root_id:String,parent_id:String,stored:String,group_op:String,
}
impl BoundOrdinaryDestination{
 pub fn qualify_recent(store:&Store,journal:&mut HistoryJournal,authority:&RecentHistoryAuthority,
  logical:&str,clock:u64,window:u32)->Result<Option<Self>>{
  let Some((recent,identity))=journal.recent_ordinary_destination(authority,logical,clock,window)? else{return Ok(None)};
  use crate::remote_history_logical_identity::{StoredMember,IdentityState};
  ensure!(identity.state==IdentityState::Recycled&&identity.scope==authority.scope()&&identity.owner==authority.owner()
   &&identity.logical_id==recent.logical_id&&identity.member.logical_relative==logical,"recent destination durable owner differs");
  let StoredMember::Ordinary{stored_relative,..}=&identity.member.stored else{bail!("recent packed representation requires common catalog")};
  ensure!(cloudsync_base::extension_rules::ordinary_files_namespace_path(logical)?==*stored_relative,"recent stored destination canonical locator differs");
  let root=root_for(store)?;let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
  ensure!(root_id==authority.history().root_id&&root_id==authority.trash().root_id,"recent actual root differs");
  let(path,parents)=direct_local_path_lease(&root,stored_relative)?.context("recent current parent absent")?;
  let parent_id=cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("recent current held parent")?)?;
  ensure!(absent(&path)?,"recent current destination occupied");
  Ok(Some(Self{stored:stored_relative.clone(),identity,root_id,parent_id,group_op:recent.group_op}))
 }
 pub fn logical_id(&self)->[u8;32]{self.identity.logical_id}
 pub fn group_op(&self)->&str{&self.group_op}
 pub fn parent_id(&self)->&str{&self.parent_id}
 pub fn path<'a>(&'a self,logical:&str)->Result<&'a str>{
  ensure!(logical==self.identity.member.logical_relative,"recent current logical path differs");Ok(&self.stored)
 }
 fn verify_parent(&self,root:&Path,logical:&str)->Result<PathBuf>{
  let(path,parents)=direct_local_path_lease(root,self.path(logical)?)?.context("recent current ancestor absent")?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("recent actual parent")?)?==self.parent_id,"recent current parent changed");
  Ok(path)
 }
 fn require_plan(&self,plan:&ReactivateHistoryPlan)->Result<()>{
  ensure!(plan.group_op==self.group_op&&plan.logical_id==self.identity.logical_id&&plan.scope==self.identity.scope&&plan.owner==self.identity.owner&&plan.new_current_relative==self.identity.member.logical_relative,"recent destination plan differs");Ok(())
 }
}
pub struct LocalHistoryTransport{root:PathBuf,proof:ScopeProof,scope:[u8;32],owner:[u8;32],current:Option<BoundOrdinaryCurrent>,destination:Option<BoundOrdinaryDestination>}
impl LocalHistoryTransport{
 pub fn open(store:&Store,journal:&HistoryJournal,proof:&ScopeProof,scope:[u8;32],owner:[u8;32])->Result<Self>{
  Self::open_readonly(store,&journal.read_view(),proof,scope,owner)
 }
 /// Same native read proof, borrowing the actual existing state snapshot.
 /// Does not open SQLite, acquire a writer lock or create any metadata.
 pub fn open_readonly(store:&Store,journal:&crate::remote_history_journal::HistoryReadView<'_>,proof:&ScopeProof,scope:[u8;32],owner:[u8;32])->Result<Self>{
  ensure!(journal.scope()==scope&&journal.owner()==owner,"history read owner/scope differs");
  journal.require_owned_root(proof)?;
  let root=root_for(store)?;
  let(current,_lease)=inspect_marker(&root,scope,owner,None)?;
  ensure!(&current==proof,"owned history root generation changed");
  Ok(Self{root,proof:proof.clone(),scope,owner,current:None,destination:None})
 }
 fn lease(&self)->Result<RootLease>{
  let(actual,lease)=inspect_marker(&self.root,self.scope,self.owner,None)?;
  ensure!(actual==self.proof,"owned history marker/root changed");Ok(lease)
 }
 pub fn with_current(mut self,current:BoundOrdinaryCurrent)->Result<Self>{
  ensure!(self.destination.is_none()&&current.root_id==self.proof.root_id&&current.identity.scope==self.scope&&current.identity.owner==self.owner,"bound history current owner differs");
  self.current=Some(current);Ok(self)
 }
 pub fn with_destination(mut self,dest:BoundOrdinaryDestination)->Result<Self>{
  ensure!(self.current.is_none()&&dest.root_id==self.proof.root_id&&dest.identity.scope==self.scope&&dest.identity.owner==self.owner,"recent history destination owner differs");
  self.destination=Some(dest);Ok(self)
 }
 fn live_locator<'a>(&'a self,relative:&'a str)->Result<&'a str>{
  match (&self.current,&self.destination){(Some(current),None)=>current.path(relative),(None,Some(dest))=>dest.path(relative),(None,None)=>Ok(relative),_=>bail!("ordinary live binding ambiguous")}
 }
 fn source_path(&self,relative:&str)->Result<PathBuf>{
  // Validate logical user path independent of generated history notation.
  let _=archive_path(relative,0)?;
  if let Some(dest)=&self.destination{return dest.verify_parent(&self.root,relative)}
  local_path(&self.root,self.live_locator(relative)?)
 }
 fn archive_path(&self,relative:&str)->Result<PathBuf>{
  let tail=relative.strip_prefix(&format!("{HISTORY_ROOT}/")).context("archive outside owned root")?;
  ensure!(tail!=MARKER&&!tail.is_empty()&&cloudsync_base::model::valid_path(tail)&&!cloudsync_base::model::has_reserved_dot_segment(tail),"not a history file leaf");
  local_path(&self.root,relative)
 }
 fn verify_directory(&self,journal:&HistoryJournal,relative:&str)->Result<String>{
  self.verify_directory_readonly(&journal.read_view(),relative)
 }
 fn verify_directory_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,relative:&str)->Result<String>{
  journal.require_owned_root(&self.proof)?;
  if relative.is_empty(){return Ok(self.proof.history_folder_id.clone());}
  ensure!(cloudsync_base::model::valid_path(relative)&&!cloudsync_base::model::has_reserved_dot_segment(relative)&&relative.split('/').count()<=128,"invalid archive directory");
  let mut parent=self.proof.history_folder_id.clone();let mut current=String::new();
  for segment in relative.split('/'){
    if !current.is_empty(){current.push('/');}current.push_str(segment);
    let p=local_path(&self.root,&format!("{HISTORY_ROOT}/{current}"))?;
    let id=cloudsync_base::model::ordinary_directory_full_identity(&p)?;
    journal.require_directory(&self.proof,&current,&id,&parent)?;parent=id;
  }
  Ok(parent)
 }
 fn verify_archive_parent(&self,journal:&HistoryJournal,relative:&str)->Result<String>{
  self.verify_archive_parent_readonly(&journal.read_view(),relative)
 }
 fn verify_archive_parent_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,relative:&str)->Result<String>{
  let tail=relative.strip_prefix(&format!("{HISTORY_ROOT}/")).context("archive outside history root")?;
  self.verify_directory_readonly(journal,tail.rsplit_once('/').map_or("",|(parent,_)|parent))
 }
 /// Positive absence under a held, exactly bound parent before journaling.
 pub fn observe_fresh_directory(&self,journal:&HistoryJournal,relative:&str)->Result<Option<String>>{
  self.observe_fresh_directory_readonly(&journal.read_view(),relative)
 }
 pub(crate) fn observe_fresh_directory_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,relative:&str)->Result<Option<String>>{
  ensure!(cloudsync_base::model::valid_path(relative)&&!cloudsync_base::model::has_reserved_dot_segment(relative),"invalid history directory");
  let _owner=self.lease()?;let full=format!("{HISTORY_ROOT}/{relative}");
  let(path,parents)=direct_local_path_lease(&self.root,&full)?.context("history directory parent missing")?;
  let parent=self.verify_directory_readonly(journal,relative.rsplit_once('/').map_or("",|(p,_)|p))?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(parents.last().context("held history parent")?)?==parent,"history directory parent identity changed");
  Ok(absent(&path)?.then_some(parent))
 }
 pub fn create_owned_directory(&self,journal:&HistoryJournal,ticket:&HistoryDirectoryReservation)->Result<String>{
  self.require_ticket(ticket.scope(),ticket.owner())?;
  let relative=ticket.relative();
  let _owner=self.lease()?;let full=format!("{HISTORY_ROOT}/{relative}");
  let(path,parents)=direct_local_path_lease(&self.root,&full)?.context("history directory parent unavailable")?;
  let held=parents.last().context("held archive parent")?;
  let parent=self.verify_directory(journal,relative.rsplit_once('/').map_or("",|(p,_)|p))?;
  ensure!(parent==ticket.parent_id()&&cloudsync_base::model::ordinary_directory_full_identity_handle(held)?==parent&&absent(&path)?,"history directory create target/parent differs");
  let created=create_directory(held,path.file_name().context("history directory leaf")?)?;
  let id=cloudsync_base::model::ordinary_directory_full_identity_handle(&created)?;
  ensure!(cloudsync_base::model::ordinary_directory_full_identity(&path)?==id,"new history child name changed");
  cloudsync_base::model::sync_dir(path.parent().context("archive child parent")?)?;Ok(id)
 }
 fn observe_readonly(&self,relative:&str,path:&Path,journal:Option<&crate::remote_history_journal::HistoryReadView<'_>>)->Result<Option<HistoryObjectReceipt>>{
  let _owner=self.lease()?;
  let Some((actual,_parents))=direct_local_path_lease(&self.root,relative)? else{return Ok(None)};
  ensure!(&actual==path,"history observation path changed");
  if let Some(journal)=journal{let parent=self.verify_archive_parent_readonly(journal,relative)?;ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(_parents.last().context("archive parent")?)?==parent,"archive observation parent changed");}
  if absent(path)?{return Ok(None)}
  let f=open_observe(path)?;let r=receipt(&f,relative)?;
  security::locked_path_matches(&f,path)?;
  ensure!(receipt(&f,relative)?==r,"history observation changed");Ok(Some(r))
 }
 pub(crate) fn observe_archive_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,relative:&str)->Result<Option<HistoryObjectReceipt>>{
  self.observe_readonly(relative,&self.archive_path(relative)?,Some(journal))
 }
 pub(crate) fn list_complete_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>)->Result<Vec<HistoryObjectReceipt>>{
  let _owner=self.lease()?;journal.require_owned_root(&self.proof)?;
  // Two bounded metadata observations using native batch directory enumeration
  // (`FileFullDirectoryInfo`) and parent-handle-relative `NtCreateFile` leaf
  // observation. Preserves exact held parent/root leases, two-pass native
  // generation/USN verification, and zero mutation authority.
  fn census(this:&LocalHistoryTransport,journal:&crate::remote_history_journal::HistoryReadView<'_>,inside:&str,depth:usize,rows:&mut Vec<HistoryObjectReceipt>,seen:&mut usize,path_buf:&mut Vec<u16>)->Result<()>{
   use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY,FILE_ATTRIBUTE_REPARSE_POINT};
   ensure!(depth<=128,"history census depth exceeds bound");
   let relative=if inside.is_empty(){HISTORY_ROOT.to_owned()}else{format!("{HISTORY_ROOT}/{inside}")};
   let expected=this.verify_directory_readonly(journal,inside)?;
   let(folder,_parents)=direct_local_path_lease(&this.root,&relative)?.context("history census parent unavailable")?;
   let held=cloudsync_base::model::ordinary_directory_lease(&folder)?;
   ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&held)?==expected,"history census directory changed");
   let canonical_prefix=canonical_parent_prefix_utf16(&folder)?;
   let mut iter=BatchDirIter::new();
   while let Some((leaf,leaf_utf16,attrs))=iter.next_entry(&held)?{
    if inside.is_empty()&&leaf==MARKER{continue;}
    ensure!(attrs&FILE_ATTRIBUTE_REPARSE_POINT==0,"history census encountered reparse point");
    *seen=seen.checked_add(1).context("history census count overflow")?;
    ensure!(*seen<=MAX_HISTORY_ENTRIES,"history census count exceeds bound");
    let child=if inside.is_empty(){leaf}else{format!("{inside}/{leaf}")};
    ensure!(cloudsync_base::model::valid_path(&child)&&!cloudsync_base::model::has_reserved_dot_segment(&child),"unrecognized history entry");
    let child_rel=format!("{HISTORY_ROOT}/{child}");
    if attrs&FILE_ATTRIBUTE_DIRECTORY!=0{census(this,journal,&child,depth+1,rows,seen,path_buf)?;}
    else{
     ensure!(attrs&(0x1000|0x40000|0x400000)==0,"history census encountered nonlocal placeholder");
     #[cfg(test)] crate::remote_history_journal::flow::history_read_meter::native_leaf();
     rows.push(observe_leaf_in_held_parent(&held,&canonical_prefix,&leaf_utf16,&child_rel,path_buf)?);
    }
   }
   ensure!(cloudsync_base::model::ordinary_directory_full_identity_handle(&held)?==expected
    &&cloudsync_base::model::ordinary_directory_full_identity(&folder)?==expected,"history census directory replaced");Ok(())
  }
  let mut path_buf=Vec::with_capacity(32768);
  let mut read=||->Result<Vec<HistoryObjectReceipt>>{
   #[cfg(test)] crate::remote_history_journal::flow::history_read_meter::native_pass();
   let mut rows=Vec::new();let mut seen=0;census(self,journal,"",0,&mut rows,&mut seen,&mut path_buf)?;rows.sort_by(|a,b|a.relative.cmp(&b.relative));Ok(rows)
  };
  let first=read()?;let second=read()?;
  ensure!(first==second,"history census changed; no purge preview");let _=self.lease()?;Ok(second)
 }
 fn require_ticket(&self,scope:[u8;32],owner:[u8;32])->Result<()>{
  ensure!(scope==self.scope&&owner==self.owner,"history armed ticket scope changed");Ok(())
 }
}
impl HistoryTransport for LocalHistoryTransport{
 fn root(&self)->&ScopeProof{&self.proof}
 fn scope(&self)->[u8;32]{self.scope}
 fn owner(&self)->[u8;32]{self.owner}
 fn validate_current_layout(&self,identity:&crate::remote_history_logical_identity::LogicalIdentity)->Result<()>{
  match &self.current{Some(current)=>current.validate(identity),None=>require_root_relative_current(identity)}
 }
 fn validate_publication_layout(&self,logical:&str,stored:&str)->Result<()>{
  ensure!(self.live_locator(logical)?==stored,"published actual stored locator differs");Ok(())
 }
 fn observe_original(&self,relative:&str)->Result<Option<HistoryObjectReceipt>>{
  let mut result=self.observe_readonly(self.live_locator(relative)?,&self.source_path(relative)?,None)?;
  if let Some(item)=result.as_mut(){item.relative=relative.into();}
  Ok(result)
 }
 fn observe_archive(&self,journal:&HistoryJournal,relative:&str)->Result<Option<HistoryObjectReceipt>>{self.observe_archive_readonly(&journal.read_view(),relative)}
 fn list_complete(&self,journal:&HistoryJournal)->Result<Vec<HistoryObjectReceipt>>{
  self.list_complete_readonly(&journal.read_view())
 }
 fn move_old(&self,journal:&HistoryJournal,ticket:ArmedHistoryMove,qualification:&QualifiedHistoryMove)->Result<VerifiedNativeArchive>{
  self.require_ticket(ticket.scope(),ticket.owner())?;qualification.require_scope(self.scope)?;journal.require_owned_root(&self.proof)?;
  let intent=ticket.intent();
  ensure!(matches!(intent.after,crate::remote_history_journal::AfterArchive::Replace),"only replacement creates history; deletion uses separate recycle route");
  ensure!(archive_path(&intent.original_relative,intent.unix_ms)?==intent.archive_relative,"archive path differs from armed intent");
  let _owner=self.lease()?;
  let _=self.source_path(&intent.original_relative)?;
  let _=self.archive_path(&intent.archive_relative)?;
  let expected_parent=self.verify_archive_parent(journal,&intent.archive_relative)?;
  ensure!(self.destination.is_none(),"recent destination cannot archive an existing current");
  let logical=cloudsync_base::remote_history::CurrentFileVersion{logical_id:intent.logical_id,relative:intent.original_relative.clone(),object_id:intent.old_id.clone(),object_version:intent.old_version.clone(),stored_bytes:intent.stored_bytes};
  self.validate_current_layout(&journal.require_current_ordinary_member(&logical)?)?;
  if let Some(c)=&self.current{c.require_ticket_current(&logical)?;}
  let (old,object,content)=move_exact_leaf_verified(&self.root,self.live_locator(&intent.original_relative)?,&intent.archive_relative,self.current.as_ref().map(|c|c.parent_id.as_str()),
   &expected_parent,&intent.old_id,&intent.old_version,intent.stored_bytes)?;
  let _=self.lease()?;
  let native_move_proof=*blake3::hash(&serde_json::to_vec(&("native-history-move-v1",self.scope,self.owner,ticket.op(),old,&object,(content.size,content.digest.as_str())))?).as_bytes();
  Ok(VerifiedNativeArchive{object,native_move_proof})
 }
 fn purge_version(&self,journal:&HistoryJournal,ticket:ArmedPermanentPurge,qualification:&QualifiedPermanentDelete)->Result<[u8;32]>{
  self.require_ticket(ticket.scope(),ticket.owner())?;qualification.require_scope(self.scope)?;journal.require_owned_root(&self.proof)?;
  let _owner=self.lease()?;let old=ticket.record();
  let _=self.archive_path(&old.archive_relative)?;
  let expected_parent=self.verify_archive_parent(journal,&old.archive_relative)?;
  let current=delete_exact_leaf(&self.root,&old.archive_relative,&expected_parent,&old.object_id,&old.object_version,old.stored_bytes)?;
  let _=self.lease()?;
  Ok(*blake3::hash(&serde_json::to_vec(&("native-history-permanent-absence-v1",self.scope,self.owner,ticket.op(),current))?).as_bytes())
 }
}

#[cfg(test)]mod tests{
 use super::*;
 #[test]fn native_history_root_create_receipt_no_adoption()->Result<()>{
  let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
  fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
  let store=Store::Local(root.clone());let scope=[11;32];let owner=[12;32];
  let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
  let actual=observe_fresh_root(&store)?.context("fresh root")?;
  let nonce="0123456789abcdef0123456789abcdef";
  journal.reserve_root(&actual,nonce)?;
  let ticket=journal.arm_root_create(&actual,nonce)?;
  let proof=create_fresh_root(&store,&ticket)?;
  journal.verify_created_root(ticket,&proof)?;
  let transport=LocalHistoryTransport::open(&store,&journal,&proof,scope,owner)?;
  assert_eq!(transport.root(),&proof);
  assert!(transport.list_complete(&journal)?.is_empty());
  let parent=transport.observe_fresh_directory(&journal,"Docs")?.context("fresh child")?;
  journal.reserve_directory(&proof,"Docs",&parent)?;
  let ticket=journal.arm_directory_create(&proof,"Docs",&parent)?;
  let id=transport.create_owned_directory(&journal,&ticket)?;
  journal.verify_created_directory(&proof,ticket,&id)?;
  assert!(transport.observe_fresh_directory(&journal,"Docs/Sub")?.is_some());
  fs::create_dir(root.join(HISTORY_ROOT).join("unowned"))?;
  assert!(transport.observe_fresh_directory(&journal,"unowned/Sub").is_err());
  assert!(transport.list_complete(&journal).is_err());
  assert!(observe_fresh_root(&store)?.is_none());
  assert!(inspect_reserved_root(&store,scope,owner,&actual,"fedcba9876543210").is_err());
  Ok(())
 }
}

#[cfg(test)]
#[test]
fn owned_namespace_marker_domains_are_disjoint_and_history_unchanged()->Result<()>{
 let h=marker_bytes(LocalOwnedNamespace::History,[1;32],[2;32],"1234")?;
 let t=marker_bytes(LocalOwnedNamespace::Trash,[1;32],[2;32],"1234")?;
 assert!(h.starts_with(b"CloudSync remote history marker v1\n"));
 assert!(t.starts_with(b"CloudSync remote trash marker v1\n"));
 assert_ne!(h,t);
 assert_ne!(LocalOwnedNamespace::History.marker_relative(),LocalOwnedNamespace::Trash.marker_relative());
 Ok(())
}

#[cfg(test)]
#[test]
fn common_native_move_no_clobber_and_exact_file_identity()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().canonicalize()?;
 fs::create_dir(root.join("source"))?;fs::create_dir(root.join("target"))?;
 fs::write(root.join("source/a"),b"synthetic source")?;
 fs::write(root.join("target/a"),b"foreign")?;
 let src=cloudsync_base::model::ordinary_directory_full_identity(&root.join("source"))?;
 let dst=cloudsync_base::model::ordinary_directory_full_identity(&root.join("target"))?;
 let f=open_observe(&root.join("source/a"))?;let before=receipt(&f,"source/a")?;drop(f);
 assert!(move_exact_leaf(&root,"source/a","target/a",Some(&src),&dst,&before.object_id,&before.object_version,before.stored_bytes).is_err());
 assert_eq!(fs::read(root.join("target/a"))?,b"foreign");
 assert_eq!(fs::read(root.join("source/a"))?,b"synthetic source");
 assert!(move_exact_leaf(&root,"source/a","target/b",Some(&src),&dst,&before.object_id,"stale",before.stored_bytes).is_err());
 let (old,new)=move_exact_leaf(&root,"source/a","target/b",Some(&src),&dst,&before.object_id,&before.object_version,before.stored_bytes)?;
 assert_eq!(old.object_id,new.object_id);assert_eq!(old.stored_bytes,new.stored_bytes);
 assert_eq!(fs::read(root.join("target/b"))?,b"synthetic source");
 assert!(!root.join("source/a").exists());
 Ok(())
}

#[cfg(test)]
#[test]
fn local_owned_trash_root_and_directory_ledger_reject_unknown_children()->Result<()>{
 use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence};
 let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;
 let root=root.canonicalize()?;let store=Store::Local(root.clone());let scope=[21;32];let owner=[22;32];
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 // Synthetic qualification only for this fixture, not a selected user's Local store.
 let cap=ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
 let (root_id,absence)=observe_fresh_trash_root(&store)?.context("fresh trash root")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_trash_root(&root_id,nonce,absence,&cap)?;
 let ticket=journal.arm_trash_root_create(&root_id,nonce,absence)?;
 let(proof,creation)=create_fresh_trash_root(&store,&ticket)?;
 journal.verify_created_trash_root(ticket,&proof,absence,creation)?;
 let auth=journal.require_owned_trash_root(&proof)?;
 let transport=LocalOwnedTrashTransport::open(&store,&journal,&auth)?;
 let group="1234567890abcdef1234567890abcdef";
 let(parent,absence)=transport.observe_fresh_directory(&journal,group)?.context("fresh group")?;
 journal.reserve_trash_directory(&proof,group,&parent,absence)?;
 let ticket=journal.arm_trash_directory_create(&proof,group,&parent)?;
 let (id,created)=transport.create_owned_directory(&journal,&ticket)?;
 journal.verify_created_trash_directory(&proof,ticket,&id,created)?;
 assert!(transport.observe_fresh_directory(&journal,&format!("{group}/current"))?.is_some());
 fs::create_dir(root.join(".cloudsync-trash").join(group).join("history"))?;
 assert!(transport.observe_fresh_directory(&journal,&format!("{group}/history/foreign")).is_err());
 assert!(observe_fresh_trash_root(&store)?.is_none());
 assert!(inspect_reserved_trash_root(&store,scope,owner,&root_id,"1234567890abcdef1234567890abcdef").is_err());
 Ok(())
}

#[cfg(test)]
fn enroll_fixture_plain_member(journal:&mut HistoryJournal,root:&Path,scope:[u8;32],owner:[u8;32],relative:&str,expected:&[u8],actual_root_id:&str)->Result<(HistoryObjectReceipt,crate::remote_history_logical_identity::LogicalIdentity)>{
 use crate::remote_history_logical_identity::{PublishedMember,StoredMember,NewIdentityAdmission};
 let mut f=open_observe(&root.join(relative))?;let before=receipt(&f,relative)?;
 let mut bytes=Vec::new();(&mut f).take(1024).read_to_end(&mut bytes)?;
 ensure!(bytes.as_slice()==expected&&before.stored_bytes==Some(bytes.len() as u64)&&receipt(&f,relative)?==before,"fixture committed member readback changed");
 let b3=*blake3::hash(&bytes).as_bytes();
 let member=PublishedMember{logical_relative:relative.into(),logical_len:bytes.len() as u64,logical_b3:b3,
  committed_membership_proof:observation_digest(("fixture-committed-logical-member",scope,owner,actual_root_id,&before,b3))?,
  stored:StoredMember::Ordinary{stored_relative:relative.into(),object_id:before.object_id.clone(),object_version:before.object_version.clone(),stored_bytes:bytes.len() as u64}};
 // Isolated fresh fixture root and state, verified actual group history
 // absence before admission; no path/hash-derived ID or legacy adoption.
 ensure!(journal.observe_committed_identity(&member)?.is_none(),"fixture logical member already enrolled");
 let absence_proof=observation_digest(("fixture-fresh-logical-absence",scope,owner,actual_root_id,relative))?;
 let identity=journal.admit_committed_identity(member,NewIdentityAdmission::FirstKnownCommitted{absence_proof})?;
 assert_ne!(identity.logical_id,[0;32]);Ok((before,identity))
}
#[cfg(test)]
#[test]
fn local_ordinary_common_delayed_recycle_and_restore_same_inode()->Result<()>{
 use cloudsync_base::remote_history::{HistoryInventory,CurrentFileVersion,HistoryGroupObservation,GroupRestoreChoice,history_status,HistoryFamily,ProviderHistory};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use cloudsync_base::remote_recycle::RecyclePurgeSelection;
 use crate::remote_delete_delay::{RemoteDeleteDelay,PendingDeleteIntent,DelayObservation};
 use crate::remote_history_journal::recycle_flow::{recycle_current_group,restore_group};
 use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence,
  NativeRecyclePresence,RecycleAdvertisement,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy};
 let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
 let store=Store::Local(root.clone());let scope=[31;32];let owner=[32;32];
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let cap=ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
 let status=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,
  operations:RecycleOperations::all(RecycleOpEvidence::Advertised)},None,Some(cap),RecycleStrategy::MoveToOwnedTrash,
  Some(true),RecycleViewOrigin::ManagedScopedInventory);
 let (root_id,absence)=observe_fresh_trash_root(&store)?.context("fresh trash root")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_trash_root(&root_id,nonce,absence,&cap)?;
 let t=journal.arm_trash_root_create(&root_id,nonce,absence)?;
 let(proof,create)=create_fresh_trash_root(&store,&t)?;
 journal.verify_created_trash_root(t,&proof,absence,create)?;
 let auth=journal.require_owned_trash_root(&proof)?;
 let transport=LocalOwnedTrashTransport::open(&store,&journal,&auth)?;
 let route=journal.bind_owned_trash_route(&proof,&cap,&status)?;
 let op="1234567890abcdef1234567890abcdef";
 for relative in [op.to_owned(),format!("{op}/current")]{
  let(parent,abs)=transport.observe_fresh_directory(&journal,&relative)?.context("fresh group child")?;
  journal.reserve_trash_directory(&proof,&relative,&parent,abs)?;
  let t=journal.arm_trash_directory_create(&proof,&relative,&parent)?;
  let(id,created)=transport.create_owned_directory(&journal,&t)?;
  journal.verify_created_trash_directory(&proof,t,&id,created)?;
 }
 let history_absence=observe_fresh_root(&store)?.context("actual history absent")?;
 assert_eq!(history_absence,root_id);
 let group_auth=journal.bind_group_no_owned_history(&root_id,observation_digest(("fixture-history-absence",&root_id))?)?;
 let qualification=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:true,no_payload_copy:true,
  native_recycle_no_clobber:true,native_restore_no_clobber:true,permanent_delete_exact:true,exact_readbacks_and_negative_guards:true})?;
 fs::write(root.join("original.bin"),b"synthetic content")?;
 let(old,logical)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,"original.bin",b"synthetic content",&root_id)?;
 let(seq,versions)=journal.group_archive_metadata_census(&group_auth)?;
 let history_inventory=HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)?;
 let current=CurrentFileVersion{
  logical_id:logical.logical_id,relative:"original.bin".into(),object_id:old.object_id.clone(),object_version:old.object_version.clone(),stored_bytes:old.stored_bytes};
 let pending=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),
  expected_remote_version:current.object_version.clone(),baseline_proof:logical.member.committed_membership_proof};
 // Separate synthetic local source namespace, not the remote Store's path.
 let local=d.path().join("local");fs::create_dir(&local)?;
 let local_absence=||->Result<[u8;32]>{
  ensure!(absent(&local.join("original.bin"))?,"fixture local path is present");
  observation_digest(("fixture-owned-local-absence",cloudsync_base::model::ordinary_directory_full_identity(&local)?,"original.bin"))
 };
 let live_predecessor=||->Result<[u8;32]>{
  let file=open_observe(&root.join("original.bin"))?;let fresh=receipt(&file,"original.bin")?;
  ensure!(fresh==old,"fixture remote predecessor changed");
  observation_digest(("fixture-remote-live",&fresh))
 };
 let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 // Actual reappearance before the first due instant cancels the
 // synthetic waiting row without touching remote content.
 assert_eq!(delay.observe_missing(&pending,100,4,local_absence()?)?,DelayObservation::Waiting{due_ms:4100});
 let local_path=local.join("original.bin");
 fs::write(&local_path,b"synthetic changed replacement")?;
 let mut present=open_observe(&local_path)?;
 let present_id=receipt(&present,"original.bin")?;
 let mut bytes=Vec::new();present.read_to_end(&mut bytes)?;
 assert_eq!(bytes,b"synthetic changed replacement");
 ensure!(receipt(&present,"original.bin")?==present_id,"fixture reappearance changed");
 let present_proof=observation_digest(("fixture-actual-reappearance",&present_id,blake3::hash(&bytes).to_hex().to_string()))?;
 drop(present);
 assert_eq!(delay.observe_reappeared(&pending,present_proof)?,crate::remote_delete_delay::Reappeared::CancelledBeforeDispatchReplaceSameLogical);
 assert!(delay.next_due()?.is_none());
 assert_eq!(receipt(&open_observe(&root.join("original.bin"))?,"original.bin")?,old);
 assert_eq!(journal.observe_committed_identity(&logical.member)?.context("predecessor identity disappeared")?.logical_id,logical.logical_id);
 fs::remove_file(&local_path)?;
 // A second absence starts a fresh four-second delay.
 assert_eq!(delay.observe_missing(&pending,1000,4,local_absence()?)?,DelayObservation::Waiting{due_ms:5000});
 assert!(delay.arm_due(&pending,4999,4,local_absence()?,live_predecessor()?).is_err());
 assert!(root.join("original.bin").exists());
 let ticket=delay.arm_due(&pending,5000,4,local_absence()?,live_predecessor()?)?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&auth,None)?;
 let hstatus=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Unsupported,scope,None,false,None,false);
 let (plan,group_proof)=recycle_current_group(&mut journal,&adapter,&group_auth,&history_inventory,&hstatus,&status,Some(&route),None,
  &qualification,ticket,op,current,||Ok(5001),3600)?;
 assert_ne!(group_proof,[0;32]);
 assert_eq!(journal.delayed_group_completion_proof(op)?,group_proof);
 assert_eq!(delay.observe_missing(&pending,5002,4,local_absence()?)?,DelayObservation::AlreadyConfirmed);
 assert!(delay.due_paths(5003,4,16)?.is_empty());
 assert!(absent(&root.join("original.bin"))?);
 fs::write(root.join("original.bin"),b"foreign new content")?;
 let inventory=adapter.census(&journal)?;
 let record=inventory.select_group(op)?.clone();
 assert_eq!(inventory.records().len(),1);
 let original_target=plan.restore_plan(GroupRestoreChoice::Original)?;
 assert!(adapter.restore_preflight(&journal,&record,&original_target).is_err());
 let target=plan.restore_plan(GroupRestoreChoice::Alternate{relative:"restored.bin".into(),explicit_user_choice:true})?;
 assert!(absent(&root.join("restored.bin"))?);
 let preflight=adapter.restore_preflight(&journal,&record,&target)?;
 assert_eq!(adapter.restore_preflight(&journal,&record,&target)?,preflight);
 // Advance past one Windows filesystem timestamp tick so NTFS tunneling
 // deterministically assigns a newer CreationTime to the intervening target
 // before it is removed and replaced by the restored original inode.
 std::thread::sleep(std::time::Duration::from_millis(25));
 fs::write(root.join("restored.bin"),b"intervening target")?;
 assert!(adapter.restore_preflight(&journal,&record,&target).is_err());
 fs::remove_file(root.join("restored.bin"))?;
 let preflight=adapter.restore_preflight(&journal,&record,&target)?;
 let inventory_digest=inventory.purge_preview(&RecyclePurgeSelection::All)?.digest;
 let restored=restore_group(&mut journal,&adapter,&qualification,op,&inventory_digest,preflight,
  target.choice.clone(),||Ok(5004),3600)?;
 assert_eq!(restored.action,HistoryGroupAction::Restore);
 assert_eq!(restored.member_count,plan.members.len());
 assert_eq!(restored.group_op,op);
 assert_ne!(restored.proof,[0;32]);
 let f=open_observe(&root.join("restored.bin"))?;
 assert_eq!(direct_local_file_id(&f)?,old.object_id);
 let actual=receipt(&f,"restored.bin")?;drop(f);
 let conn=cloudsync_workspace_state::open(&state)?;
 let after=crate::remote_history_logical_identity::require_ordinary_version(&conn,scope,owner,logical.logical_id,"restored.bin",&actual.object_id,&actual.object_version,actual.stored_bytes,crate::remote_history_logical_identity::IdentityState::Live)?;
 assert_eq!(after.sequence,logical.sequence+2);assert_eq!(after.member.logical_b3,logical.member.logical_b3);
 assert_eq!(fs::read(root.join("restored.bin"))?,b"synthetic content");
 assert_eq!(fs::read(root.join("original.bin"))?,b"foreign new content");
 assert!(absent(&root.join(".cloudsync-history"))?);
 assert!(adapter.census(&journal)?.records().is_empty());
 fs::write(root.join(".cloudsync-trash").join(op).join("current").join("foreign.bin"),b"unregistered bytes")?;
 assert!(adapter.census(&journal).is_err());
 Ok(())
}

#[cfg(test)]
#[test]
fn common_native_permanent_leaf_stale_refuses_unrelated_survives()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().canonicalize()?;
 fs::write(root.join("owned.bin"),b"owned synthetic bytes")?;
 fs::write(root.join("foreign.bin"),b"foreign")?;
 let parent=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
 let file=open_observe(&root.join("owned.bin"))?;let expected=receipt(&file,"owned.bin")?;drop(file);
 assert!(delete_exact_leaf(&root,"owned.bin",&parent,&expected.object_id,"stale",expected.stored_bytes).is_err());
 assert_eq!(fs::read(root.join("owned.bin"))?,b"owned synthetic bytes");
 assert_eq!(delete_exact_leaf(&root,"owned.bin",&parent,&expected.object_id,&expected.object_version,expected.stored_bytes)?,expected);
 assert!(absent(&root.join("owned.bin"))?);
 assert_eq!(fs::read(root.join("foreign.bin"))?,b"foreign");
 Ok(())
}

#[cfg(test)]
#[test]
fn ordinary_permanent_only_shared_flow_creates_no_trash_or_history_root()->Result<()>{
 use cloudsync_base::remote_history::{HistoryInventory,CurrentFileVersion,HistoryGroupObservation};
 use cloudsync_base::remote_recycle::{RecycleOperations,RecycleOpEvidence,NativeRecyclePresence,RecycleAdvertisement,
  RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy};
 use crate::remote_delete_delay::{RemoteDeleteDelay,PendingDeleteIntent,DelayObservation};
 use crate::remote_history_journal::recycle_flow::permanently_delete_current_group;
 let d=tempfile::tempdir()?;let root=d.path().join("remote");let state=d.path().join("state");let local=d.path().join("local");
 fs::create_dir(&root)?;fs::create_dir(&state)?;fs::create_dir(&local)?;
 let root=root.canonicalize()?;let store=Store::Local(root.clone());let scope=[41;32];let owner=[42;32];
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let root_id=observe_fresh_root(&store)?.context("actual history root absent")?;
 let authority=journal.bind_group_no_owned_history(&root_id,observation_digest(("fixture-absent-history",&root_id))?)?;
 let adapter=LocalPermanentGroupAdapter::open(&store,&journal,&authority)?;
 let qualification=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:true,no_payload_copy:true,
  native_recycle_no_clobber:false,native_restore_no_clobber:false,permanent_delete_exact:true,exact_readbacks_and_negative_guards:true})?;
 // Synthetic advertised absence for this fixture only. Product does not
 // infer native recycle presence/absence from the local backend name.
 let status=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Absent,
  operations:RecycleOperations::all(RecycleOpEvidence::Unsupported)},None,None,RecycleStrategy::ProviderDefault,
  Some(false),RecycleViewOrigin::Unavailable);
 fs::write(root.join("owned.bin"),b"synthetic owned bytes")?;fs::write(root.join("foreign.bin"),b"foreign bytes")?;
 let(before,logical)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,"owned.bin",b"synthetic owned bytes",&root_id)?;
 let current=CurrentFileVersion{logical_id:logical.logical_id,relative:"owned.bin".into(),object_id:before.object_id.clone(),
  object_version:before.object_version.clone(),stored_bytes:before.stored_bytes};
 let pending=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),
  expected_remote_version:current.object_version.clone(),baseline_proof:logical.member.committed_membership_proof};
 let local_absence=||->Result<[u8;32]>{
  ensure!(absent(&local.join("owned.bin"))?,"fixture local file present");
  observation_digest(("fixture-local-absence",cloudsync_base::model::ordinary_directory_full_identity(&local)?,"owned.bin"))
 };
 let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 assert_eq!(delay.observe_missing(&pending,1000,4,local_absence()?)?,DelayObservation::Waiting{due_ms:5000});
 let f=open_observe(&root.join("owned.bin"))?;let live=receipt(&f,"owned.bin")?;drop(f);assert_eq!(live,before);
 let ticket=delay.arm_due(&pending,5000,4,local_absence()?,observation_digest(("fixture-remote-live",&live))?)?;
 let(seq,versions)=journal.group_archive_metadata_census(&authority)?;
 let inventory=HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)?;
 let op="42424242424242424242424242424242";
 let(plan,proof)=permanently_delete_current_group(&mut journal,&adapter,&authority,&inventory,&status,&qualification,ticket,op,current,||Ok(5001),3600)?;
 assert_eq!(plan.members.len(),1);assert_ne!(proof,[0;32]);
 assert_eq!(journal.delayed_group_completion_proof(op)?,proof);
 assert!(absent(&root.join("owned.bin"))?);assert_eq!(fs::read(root.join("foreign.bin"))?,b"foreign bytes");
 let conn=cloudsync_workspace_state::open(&state)?;
 let after=crate::remote_history_logical_identity::require_ordinary_version(&conn,scope,owner,logical.logical_id,"owned.bin",&before.object_id,&before.object_version,before.stored_bytes,crate::remote_history_logical_identity::IdentityState::PermanentlyDeleted)?;
 assert_eq!(after.sequence,logical.sequence+1);
 assert!(absent(&root.join(".cloudsync-trash"))?);assert!(absent(&root.join(".cloudsync-history"))?);
 assert!(delay.due_paths(5002,4,16)?.is_empty());
 // A stale independently computed proof with otherwise exact ID/version
 // must fail before the first irreversible member dispatch. First settle
 // the actual positive prior projection, then use a distinct owned file.
 let projected=delay.confirmed_group_projection("owned.bin")?.context("fixture permanent projection")?;
 journal.validate_confirmed_delete_projection(&projected)?;
 delay.settle_projected_group(&projected,observation_digest(("fixture-index-projected",op))?)?;
 fs::write(root.join("stale.bin"),b"must remain")?;
 let(stale_file,stale_identity)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,"stale.bin",b"must remain",&root_id)?;
 let stale=CurrentFileVersion{logical_id:stale_identity.logical_id,relative:"stale.bin".into(),object_id:stale_file.object_id.clone(),object_version:stale_file.object_version.clone(),stored_bytes:stale_file.stored_bytes};
 let wrong=observation_digest(("fixture-independent-not-committed-baseline",&stale))?;
 assert_ne!(wrong,stale_identity.member.committed_membership_proof);
 let bad=PendingDeleteIntent{logical_id:stale.logical_id,relative:stale.relative.clone(),expected_remote_id:stale.object_id.clone(),expected_remote_version:stale.object_version.clone(),baseline_proof:wrong};
 ensure!(absent(&local.join("stale.bin"))?,"fixture stale local unexpectedly present");
 let absence=observation_digest(("fixture-local-absence",cloudsync_base::model::ordinary_directory_full_identity(&local)?,"stale.bin"))?;
 assert_eq!(delay.observe_missing(&bad,6000,4,absence)?,DelayObservation::Waiting{due_ms:10000});
 let f=open_observe(&root.join("stale.bin"))?;let live=receipt(&f,"stale.bin")?;drop(f);assert_eq!(live,stale_file);
 let ticket=delay.arm_due(&bad,10000,4,absence,observation_digest(("fixture-remote-live",&live))?)?;
 let(seq,versions)=journal.group_archive_metadata_census(&authority)?;
 let inventory=HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)?;
 let bad_op="43434343434343434343434343434343";
 let err=permanently_delete_current_group(&mut journal,&adapter,&authority,&inventory,&status,&qualification,ticket,bad_op,stale,||Ok(10001),3600)
  .err().context("fixture stale baseline must fail")?;
 assert!(err.to_string().contains("delayed group committed baseline proof differs"),"{err:#}");
 assert_eq!(fs::read(root.join("stale.bin"))?,b"must remain");
 assert_eq!(fs::read(root.join("foreign.bin"))?,b"foreign bytes");
 let file=open_observe(&root.join("stale.bin"))?;assert_eq!(receipt(&file,"stale.bin")?,stale_file);drop(file);
 assert!(journal.delayed_group_completion_proof(bad_op).is_err());
 let conn=cloudsync_workspace_state::open(&state)?;
 let still_live=crate::remote_history_logical_identity::require_ordinary_version(&conn,scope,owner,stale_identity.logical_id,"stale.bin",&stale_file.object_id,&stale_file.object_version,stale_file.stored_bytes,crate::remote_history_logical_identity::IdentityState::Live)?;
 assert_eq!(still_live,stale_identity);
 Ok(())
}

#[path="local_probe.rs"]
pub mod probe;

#[cfg(test)]
#[test]
fn native_move_close_generation_does_not_accept_external_same_length_write()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().canonicalize()?;
 fs::create_dir(root.join("source"))?;fs::create_dir(root.join("target"))?;
 fs::write(root.join("source/a"),b"original")?;
 let src=cloudsync_base::model::ordinary_directory_full_identity(&root.join("source"))?;
 let dst=cloudsync_base::model::ordinary_directory_full_identity(&root.join("target"))?;
 let file=open_observe(&root.join("source/a"))?;let before=receipt(&file,"source/a")?;drop(file);
 let result=move_exact_leaf_verified_impl(&root,"source/a","target/a",Some(&src),&dst,&before.object_id,&before.object_version,before.stored_bytes,None,||{
  // Synthetic race strictly after native close, same native ID and extent.
  fs::write(root.join("target/a"),b"external")?;Ok(())
 });
 assert!(result.is_err());assert!(!root.join("source/a").exists());
 assert_eq!(fs::read(root.join("target/a"))?,b"external");
 let file=open_observe(&root.join("target/a"))?;assert_eq!(receipt(&file,"target/a")?.object_id,before.object_id);
 Ok(())
}


#[cfg(test)]
#[test]
fn qualified_ordinary_member_uses_encoded_live_path_and_exact_content()->Result<()>{
 let d=tempfile::tempdir()?;let root=d.path().canonicalize()?;
 fs::create_dir(root.join("files"))?;
 let logical=".fixture";let physical=cloudsync_base::extension_rules::ordinary_files_namespace_path(logical)?;
 assert_ne!(physical,logical);
 let path=root.join(&physical);fs::write(&path,b"actual owned bytes")?;
 fs::write(root.join(logical),b"unrelated same logical name")?;
 let store=Store::Local(root.clone());let root_id=cloudsync_base::model::ordinary_directory_full_identity(&root)?;
 let file=open_observe(&path)?;let id=direct_local_file_id(&file)?;drop(file);
 let stamp=store.stat(&physical)?.context("synthetic stored stat")?;
 let baseline=OrdinaryStoredBaseline::from_direct_plain_index(logical.into(),id.clone(),18,blake3::hash(b"actual owned bytes").to_hex().to_string(),stamp.clone())?;
 let member=qualify_local_plain_member(&root,&root_id,[61;32],[62;32],&baseline)?;
 assert_eq!(member.logical(),logical);assert_eq!(member.stored_relative(),physical);assert_eq!(member.object_id(),id);
 let state=tempfile::tempdir()?;let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(state.path())?,[61;32],[62;32])?;
 let published=member.published_member()?;
 let enrolled=journal.admit_committed_identity(published,crate::remote_history_logical_identity::NewIdentityAdmission::FirstKnownCommitted{
  absence_proof:observation_digest(("isolated-fixture-empty-logical-ledger",&root_id))?})?;
 let bound=BoundOrdinaryCurrent::qualify(&store,&journal,&member)?;
 assert_eq!(bound.current().logical_id,enrolled.logical_id);
 assert!(require_root_relative_current(&enrolled).is_err());
 let fresh=observe_fresh_root(&store)?.context("fixture fresh history")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_root(&fresh,nonce)?;let ticket=journal.arm_root_create(&fresh,nonce)?;
 let proof=create_fresh_root(&store,&ticket)?;journal.verify_created_root(ticket,&proof)?;
 let transport=LocalHistoryTransport::open(&store,&journal,&proof,[61;32],[62;32])?.with_current(bound)?;
 let actual=transport.observe_original(logical)?.context("bound encoded live leaf")?;
 assert_eq!(actual.object_id,id);assert_eq!(actual.relative,logical);
 assert!(transport.validate_publication_layout(logical,&physical).is_ok());
 assert!(transport.validate_publication_layout(logical,logical).is_err());

 let wrong=OrdinaryStoredBaseline::from_direct_plain_index(logical.into(),id,18,blake3::hash(b"wrong content data").to_hex().to_string(),stamp)?;
 assert!(qualify_local_plain_member(&root,&root_id,[61;32],[62;32],&wrong).is_err());
 assert_eq!(fs::read(root.join(logical))?,b"unrelated same logical name");
 assert_eq!(fs::read(&path)?,b"actual owned bytes");
 assert_eq!(fs::read_dir(root.join("files"))?.count(),1);
 Ok(())
}

#[cfg(test)]
#[test]
fn local_encoded_restore_alternate_keeps_exact_inode_and_physical_locator()->Result<()>{
 use cloudsync_base::remote_history::{HistoryInventory,CurrentFileVersion,HistoryGroupObservation,GroupRestoreChoice,history_status,HistoryFamily,ProviderHistory};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use cloudsync_base::remote_recycle::RecyclePurgeSelection;
 use crate::remote_delete_delay::{RemoteDeleteDelay,PendingDeleteIntent,DelayObservation};
 use crate::remote_history_journal::recycle_flow::{recycle_current_group,restore_group};
 use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence,
  NativeRecyclePresence,RecycleAdvertisement,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy};
 let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
 let store=Store::Local(root.clone());let scope=[31;32];let owner=[32;32];
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let cap=ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
 let status=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,
  operations:RecycleOperations::all(RecycleOpEvidence::Advertised)},None,Some(cap),RecycleStrategy::MoveToOwnedTrash,
  Some(true),RecycleViewOrigin::ManagedScopedInventory);
 let (root_id,absence)=observe_fresh_trash_root(&store)?.context("fresh trash root")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_trash_root(&root_id,nonce,absence,&cap)?;
 let t=journal.arm_trash_root_create(&root_id,nonce,absence)?;
 let(proof,create)=create_fresh_trash_root(&store,&t)?;
 journal.verify_created_trash_root(t,&proof,absence,create)?;
 let auth=journal.require_owned_trash_root(&proof)?;
 let transport=LocalOwnedTrashTransport::open(&store,&journal,&auth)?;
 let route=journal.bind_owned_trash_route(&proof,&cap,&status)?;
 let op="1234567890abcdef1234567890abcdef";
 for relative in [op.to_owned(),format!("{op}/current")]{
  let(parent,abs)=transport.observe_fresh_directory(&journal,&relative)?.context("fresh group child")?;
  journal.reserve_trash_directory(&proof,&relative,&parent,abs)?;
  let t=journal.arm_trash_directory_create(&proof,&relative,&parent)?;
  let(id,created)=transport.create_owned_directory(&journal,&t)?;
  journal.verify_created_trash_directory(&proof,t,&id,created)?;
 }
 let history_absence=observe_fresh_root(&store)?.context("actual history absent")?;
 assert_eq!(history_absence,root_id);
 let group_auth=journal.bind_group_no_owned_history(&root_id,observation_digest(("fixture-history-absence",&root_id))?)?;
 let qualification=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:true,no_payload_copy:true,
  native_recycle_no_clobber:true,native_restore_no_clobber:true,permanent_delete_exact:true,exact_readbacks_and_negative_guards:true})?;
 fs::create_dir(root.join("files"))?;
 let original=cloudsync_base::extension_rules::ordinary_files_namespace_path("original.bin")?;
 let alternate=cloudsync_base::extension_rules::ordinary_files_namespace_path(".restored")?;
 fs::write(root.join(&original),b"synthetic content")?;
 fs::write(root.join("original.bin"),b"unrelated root original")?;
 fs::write(root.join(".restored"),b"unrelated root alternate")?;
 let file=open_observe(&root.join(&original))?;let old=receipt(&file,&original)?;drop(file);
 let stamp=store.stat(&original)?.context("encoded fixture stat")?;
 let baseline=OrdinaryStoredBaseline::from_direct_plain_index("original.bin".into(),old.object_id.clone(),17,blake3::hash(b"synthetic content").to_hex().to_string(),stamp)?;
 let actual=qualify_local_plain_member(&root,&root_id,scope,owner,&baseline)?;
 let logical=journal.admit_committed_identity(actual.published_member()?,crate::remote_history_logical_identity::NewIdentityAdmission::FirstKnownCommitted{absence_proof:observation_digest(("fixture-no-prior",&root_id,&original))?})?;
 let bound=BoundOrdinaryCurrent::qualify(&store,&journal,&actual)?;
 let(seq,versions)=journal.group_archive_metadata_census(&group_auth)?;
 let history_inventory=HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)?;
 let current=CurrentFileVersion{
  logical_id:logical.logical_id,relative:"original.bin".into(),object_id:old.object_id.clone(),object_version:old.object_version.clone(),stored_bytes:old.stored_bytes};
 let pending=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),
  expected_remote_version:current.object_version.clone(),baseline_proof:logical.member.committed_membership_proof};
 // Separate synthetic local source namespace, not the remote Store's path.
 let local=d.path().join("local");fs::create_dir(&local)?;
 let local_absence=||->Result<[u8;32]>{
  ensure!(absent(&local.join("original.bin"))?,"fixture local path is present");
  observation_digest(("fixture-owned-local-absence",cloudsync_base::model::ordinary_directory_full_identity(&local)?,"original.bin"))
 };
 let live_predecessor=||->Result<[u8;32]>{
  let file=open_observe(&root.join(&original))?;let fresh=receipt(&file,&original)?;
  ensure!(fresh==old,"fixture remote predecessor changed");
  observation_digest(("fixture-remote-live",&fresh))
 };
 let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 assert_eq!(delay.observe_missing(&pending,1000,4,local_absence()?)?,DelayObservation::Waiting{due_ms:5000});
 assert!(delay.arm_due(&pending,4999,4,local_absence()?,live_predecessor()?).is_err());
 assert!(root.join(&original).exists());
 let ticket=delay.arm_due(&pending,5000,4,local_absence()?,live_predecessor()?)?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&auth,None)?.with_current(bound)?;
 let hstatus=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Unsupported,scope,None,false,None,false);
 let (plan,group_proof)=recycle_current_group(&mut journal,&adapter,&group_auth,&history_inventory,&hstatus,&status,Some(&route),None,
  &qualification,ticket,op,current,||Ok(5001),3600)?;
 assert_ne!(group_proof,[0;32]);
 assert_eq!(journal.delayed_group_completion_proof(op)?,group_proof);
 assert_eq!(delay.observe_missing(&pending,5002,4,local_absence()?)?,DelayObservation::AlreadyConfirmed);
 assert!(delay.due_paths(5003,4,16)?.is_empty());
 assert!(absent(&root.join(&original))?);
 let projected=delay.confirmed_group_projection("original.bin")?.context("fixture settled group projection")?;
 journal.validate_confirmed_delete_projection(&projected)?;
 delay.settle_projected_group(&projected,observation_digest(("fixture-index-projected",op))?)?;
 fs::write(root.join(&original),b"foreign new content")?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&auth,None)?;
 let inventory=adapter.census(&journal)?;
 let record=inventory.select_group(op)?.clone();
 assert_eq!(inventory.records().len(),1);
 let original_target=plan.restore_plan(GroupRestoreChoice::Original)?;
 assert!(adapter.restore_preflight(&journal,&record,&original_target).is_err());
 let target=plan.restore_plan(GroupRestoreChoice::Alternate{relative:".restored".into(),explicit_user_choice:true})?;
 assert!(absent(&root.join(&alternate))?);
 let preflight=adapter.restore_preflight(&journal,&record,&target)?;
 assert_eq!(adapter.restore_preflight(&journal,&record,&target)?,preflight);
 fs::write(root.join(&alternate),b"intervening target")?;
 assert!(adapter.restore_preflight(&journal,&record,&target).is_err());
 fs::remove_file(root.join(&alternate))?;
 let preflight=adapter.restore_preflight(&journal,&record,&target)?;
 let inventory_digest=inventory.purge_preview(&RecyclePurgeSelection::All)?.digest;
 let restored=restore_group(&mut journal,&adapter,&qualification,op,&inventory_digest,preflight,
  target.choice.clone(),||Ok(5004),3600)?;
 assert_eq!(restored.action,HistoryGroupAction::Restore);
 assert_eq!(restored.member_count,plan.members.len());
 assert_eq!(restored.group_op,op);
 assert_ne!(restored.proof,[0;32]);
 let f=open_observe(&root.join(&alternate))?;
 assert_eq!(direct_local_file_id(&f)?,old.object_id);
 let actual=receipt(&f,&alternate)?;drop(f);
 let conn=cloudsync_workspace_state::open(&state)?;
 let after=crate::remote_history_logical_identity::require_ordinary_version(&conn,scope,owner,logical.logical_id,".restored",&actual.object_id,&actual.object_version,actual.stored_bytes,crate::remote_history_logical_identity::IdentityState::Live)?;
 assert_eq!(after.sequence,logical.sequence+2);assert_eq!(after.member.logical_b3,logical.member.logical_b3);
 assert_eq!(fs::read(root.join(&alternate))?,b"synthetic content");
 assert_eq!(fs::read(root.join(&original))?,b"foreign new content");
 assert_eq!(fs::read(root.join("original.bin"))?,b"unrelated root original");
 assert_eq!(fs::read(root.join(".restored"))?,b"unrelated root alternate");
 assert!(matches!(&after.member.stored,crate::remote_history_logical_identity::StoredMember::Ordinary{stored_relative,..} if stored_relative==&alternate));
 assert!(absent(&root.join(".cloudsync-history"))?);
 assert!(adapter.census(&journal)?.records().is_empty());
 fs::write(root.join(".cloudsync-trash").join(op).join("current").join("foreign.bin"),b"unregistered bytes")?;
 assert!(adapter.census(&journal).is_err());
 Ok(())
}


#[cfg(test)]
#[test]
fn local_encoded_restore_materializes_single_stage_and_recovers_index_gap()->Result<()>{
 use cloudsync_base::remote_history::{HistoryInventory,CurrentFileVersion,HistoryGroupObservation,GroupRestoreChoice,history_status,HistoryFamily,ProviderHistory};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use cloudsync_base::remote_recycle::RecyclePurgeSelection;
 use crate::remote_delete_delay::{RemoteDeleteDelay,PendingDeleteIntent,DelayObservation};
 use crate::remote_history_journal::recycle_flow::{recycle_current_group,restore_group};
 use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence,
  NativeRecyclePresence,RecycleAdvertisement,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy};
 let d=tempfile::tempdir()?;let root=d.path().join("data");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;
 let store=Store::Local(root.clone());let scope=[31;32];let owner=[32;32];
 let local=d.path().join("local");fs::create_dir(&local)?;
 let workspace=cloudsync_base::model::Workspace::open(&local,&state)?;
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let cap=ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
 let status=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,
  operations:RecycleOperations::all(RecycleOpEvidence::Advertised)},None,Some(cap),RecycleStrategy::MoveToOwnedTrash,
  Some(true),RecycleViewOrigin::ManagedScopedInventory);
 let (root_id,absence)=observe_fresh_trash_root(&store)?.context("fresh trash root")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_trash_root(&root_id,nonce,absence,&cap)?;
 let t=journal.arm_trash_root_create(&root_id,nonce,absence)?;
 let(proof,create)=create_fresh_trash_root(&store,&t)?;
 journal.verify_created_trash_root(t,&proof,absence,create)?;
 let auth=journal.require_owned_trash_root(&proof)?;
 let transport=LocalOwnedTrashTransport::open(&store,&journal,&auth)?;
 let route=journal.bind_owned_trash_route(&proof,&cap,&status)?;
 let op="1234567890abcdef1234567890abcdef";
 for relative in [op.to_owned(),format!("{op}/current")]{
  let(parent,abs)=transport.observe_fresh_directory(&journal,&relative)?.context("fresh group child")?;
  journal.reserve_trash_directory(&proof,&relative,&parent,abs)?;
  let t=journal.arm_trash_directory_create(&proof,&relative,&parent)?;
  let(id,created)=transport.create_owned_directory(&journal,&t)?;
  journal.verify_created_trash_directory(&proof,t,&id,created)?;
 }
 let history_absence=observe_fresh_root(&store)?.context("actual history absent")?;
 assert_eq!(history_absence,root_id);
 let group_auth=journal.bind_group_no_owned_history(&root_id,observation_digest(("fixture-history-absence",&root_id))?)?;
 let qualification=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:true,no_payload_copy:true,
  native_recycle_no_clobber:true,native_restore_no_clobber:true,permanent_delete_exact:true,exact_readbacks_and_negative_guards:true})?;
 fs::create_dir(root.join("files"))?;
 let original=cloudsync_base::extension_rules::ordinary_files_namespace_path("original.bin")?;
 let alternate=cloudsync_base::extension_rules::ordinary_files_namespace_path(".restored")?;
 fs::write(root.join(&original),b"synthetic content")?;
 fs::write(root.join("original.bin"),b"unrelated root original")?;
 fs::write(root.join(".restored"),b"unrelated root alternate")?;
 let file=open_observe(&root.join(&original))?;let old=receipt(&file,&original)?;drop(file);
 let stamp=store.stat(&original)?.context("encoded fixture stat")?;
 let baseline=OrdinaryStoredBaseline::from_direct_plain_index("original.bin".into(),old.object_id.clone(),17,blake3::hash(b"synthetic content").to_hex().to_string(),stamp)?;
 let actual=qualify_local_plain_member(&root,&root_id,scope,owner,&baseline)?;
 let logical=journal.admit_committed_identity(actual.published_member()?,crate::remote_history_logical_identity::NewIdentityAdmission::FirstKnownCommitted{absence_proof:observation_digest(("fixture-no-prior",&root_id,&original))?})?;
 let bound=BoundOrdinaryCurrent::qualify(&store,&journal,&actual)?;
 let(seq,versions)=journal.group_archive_metadata_census(&group_auth)?;
 let history_inventory=HistoryInventory::from_complete_observation(scope,owner,seq,versions,true)?;
 let current=CurrentFileVersion{
  logical_id:logical.logical_id,relative:"original.bin".into(),object_id:old.object_id.clone(),object_version:old.object_version.clone(),stored_bytes:old.stored_bytes};
 let pending=PendingDeleteIntent{logical_id:current.logical_id,relative:current.relative.clone(),expected_remote_id:current.object_id.clone(),
  expected_remote_version:current.object_version.clone(),baseline_proof:logical.member.committed_membership_proof};
 // Separate synthetic local source namespace, not the remote Store's path.
 let local_absence=||->Result<[u8;32]>{
  ensure!(absent(&local.join("original.bin"))?,"fixture local path is present");
  observation_digest(("fixture-owned-local-absence",cloudsync_base::model::ordinary_directory_full_identity(&local)?,"original.bin"))
 };
 let live_predecessor=||->Result<[u8;32]>{
  let file=open_observe(&root.join(&original))?;let fresh=receipt(&file,&original)?;
  ensure!(fresh==old,"fixture remote predecessor changed");
  observation_digest(("fixture-remote-live",&fresh))
 };
 let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 assert_eq!(delay.observe_missing(&pending,1000,4,local_absence()?)?,DelayObservation::Waiting{due_ms:5000});
 assert!(delay.arm_due(&pending,4999,4,local_absence()?,live_predecessor()?).is_err());
 assert!(root.join(&original).exists());
 let ticket=delay.arm_due(&pending,5000,4,local_absence()?,live_predecessor()?)?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&auth,None)?.with_current(bound)?;
 let hstatus=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Unsupported,scope,None,false,None,false);
 let (plan,group_proof)=recycle_current_group(&mut journal,&adapter,&group_auth,&history_inventory,&hstatus,&status,Some(&route),None,
  &qualification,ticket,op,current,||Ok(5001),3600)?;
 assert_ne!(group_proof,[0;32]);
 assert_eq!(journal.delayed_group_completion_proof(op)?,group_proof);
 assert_eq!(delay.observe_missing(&pending,5002,4,local_absence()?)?,DelayObservation::AlreadyConfirmed);
 assert!(delay.due_paths(5003,4,16)?.is_empty());
 assert!(absent(&root.join(&original))?);
 let projected=delay.confirmed_group_projection("original.bin")?.context("fixture settled group projection")?;
 journal.validate_confirmed_delete_projection(&projected)?;
 delay.settle_projected_group(&projected,observation_digest(("fixture-index-projected",op))?)?;
 fs::write(root.join(&original),b"foreign new content")?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&auth,None)?;
 let inventory=adapter.census(&journal)?;
 let record=inventory.select_group(op)?.clone();
 assert_eq!(inventory.records().len(),1);
 let original_target=plan.restore_plan(GroupRestoreChoice::Original)?;
 assert!(adapter.restore_preflight(&journal,&record,&original_target).is_err());
 let target=plan.restore_plan(GroupRestoreChoice::Alternate{relative:".restored".into(),explicit_user_choice:true})?;
 assert!(absent(&root.join(&alternate))?);
 let preflight=adapter.restore_preflight(&journal,&record,&target)?;
 assert_eq!(adapter.restore_preflight(&journal,&record,&target)?,preflight);
 fs::write(root.join(&alternate),b"intervening target")?;
 assert!(adapter.restore_preflight(&journal,&record,&target).is_err());
 fs::remove_file(root.join(&alternate))?;
 use crate::remote_history_journal::restore_projection::local::{prepare_local_restore_plan,hydrate_confirmed_local_restore};
 use crate::remote_history_journal::recycle_flow::{local_and_remote_restore_preflight,observe_recycle_inventory,restore_group_from_observed_with_local_projection};
 let prior=journal.restore_prior_member(&record)?;
 fs::write(workspace.root.join(".restored"),b"foreign local target")?;
 assert!(prepare_local_restore_plan(&workspace,&prior,op,".restored").is_err());
 assert_eq!(adapter.census(&journal)?.records().len(),1);
 fs::remove_file(workspace.root.join(".restored"))?;
 let local_plan=prepare_local_restore_plan(&workspace,&prior,op,".restored")?;
 let preflight=local_and_remote_restore_preflight(adapter.restore_preflight(&journal,&record,&target)?,Some(&local_plan))?;
 // Real current native group, live-WAL SDK readonly view. Compare the
 // same old mutable-owner proof but never acquire a Store writer lock or
 // create a local candidate. The existing restore below remains unchanged.
 let state_names=||->Result<std::collections::BTreeSet<std::ffi::OsString>>{
  Ok(fs::read_dir(&state)?.map(|e|e.map(|v|v.file_name())).collect::<std::io::Result<_>>()?)
 };
 let before_names=state_names()?;
 let work_names=||->Result<std::collections::BTreeSet<std::ffi::OsString>>{
  Ok(fs::read_dir(&workspace.work)?.map(|e|e.map(|v|v.file_name())).collect::<std::io::Result<_>>()?)
 };
 let before_work=work_names()?;
 assert!(absent(&root.join(".cloudsync-direct/write.lock"))?);
 let(_,borrowed)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(&state,None,|tx,_|{
  let view=crate::remote_history_journal::HistoryReadView::from_settled_snapshot(tx,scope,owner)?;
  let owned=view.require_owned_trash_root(&proof)?;
  let reader=LocalOwnedRecycleAdapter::open_readonly(&store,&view,&owned,None)?;
  let inventory=reader.census_readonly(&view)?;
  let selected=inventory.select_group(op)?;
  assert_eq!(selected,&record);
  assert!(reader.restore_preparation_readonly(&view,selected,&original_target).is_err());
  let prior=view.restore_prior_member(selected)?;
  let local_plan=prepare_local_restore_plan(&workspace,&prior,op,".restored")?;
  let remote=reader.restore_preparation_readonly(&view,selected,&target)?.preview;
  Ok((inventory.purge_preview(&RecyclePurgeSelection::All)?,local_and_remote_restore_preflight(remote,Some(&local_plan))?))
 })?;
 assert_eq!(borrowed.0.digest,inventory.purge_preview(&RecyclePurgeSelection::All)?.digest);
 assert_eq!(borrowed.1,preflight);
 assert_eq!(state_names()?,before_names);assert_eq!(work_names()?,before_work);
 assert!(absent(&root.join(".cloudsync-direct/write.lock"))?);
 assert!(absent(&root.join(&alternate))?&&absent(&workspace.root.join(".restored"))?);
 let inventory_digest=inventory.purge_preview(&RecyclePurgeSelection::All)?.digest;
 let observed=observe_recycle_inventory(&journal,&adapter)?;
 let restored=restore_group_from_observed_with_local_projection(&mut journal,observed,&qualification,op,&inventory_digest,preflight,
  target.choice.clone(),||Ok(5004),3600,Some(local_plan))?;
 let ticket=journal.confirmed_local_restore(".restored")?.context("fixture confirmed remote restore")?;
 assert_eq!(ticket.phase(),1);
 assert!(absent(&workspace.root.join(".restored"))?);
 let(ticket,lease)=hydrate_confirmed_local_restore(&workspace,&mut journal,ticket,|mut out|{
  let mut f=open_observe(&root.join(&alternate))?;
  cloudsync_base::ordinary_file::copy_checked(&mut f,&mut out,17)
 })?;
 assert_eq!(ticket.phase(),6);
 let local_id=lease.receipt().native_id.clone();drop(lease);drop(journal);
 // Simulated crash before existing index projection. Positive phase6
 // recovery verifies exact local inode; no hydration callback or extra stage.
 let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let ticket=journal.confirmed_local_restore(".restored")?.context("fixture phase6 recovery")?;
 let(ticket,lease)=hydrate_confirmed_local_restore(&workspace,&mut journal,ticket,|_|panic!("positive local phase6 must never repeat hydration"))?;
 assert_eq!(lease.receipt().native_id,local_id);lease.verify()?;
 let terminal=journal.settle_local_restore_projection(&ticket,observation_digest(("synthetic-index-projection",&local_id))?)?;
 assert!(terminal.bind_owner_receipt(&restored,&blake3::hash(b"synthetic owner aggregate").to_hex().to_string()).is_ok());
 assert!(journal.pending_local_restore_paths(256)?.is_empty());drop(lease);
 assert_eq!(fs::read(workspace.root.join(".restored"))?,b"synthetic content");
 assert!(absent(&workspace.work.join(format!("restore-{op}")))?);
 assert_eq!(restored.action,HistoryGroupAction::Restore);
 assert_eq!(restored.member_count,plan.members.len());
 assert_eq!(restored.group_op,op);
 assert_ne!(restored.proof,[0;32]);
 let f=open_observe(&root.join(&alternate))?;
 assert_eq!(direct_local_file_id(&f)?,old.object_id);
 let actual=receipt(&f,&alternate)?;drop(f);
 let conn=cloudsync_workspace_state::open(&state)?;
 let after=crate::remote_history_logical_identity::require_ordinary_version(&conn,scope,owner,logical.logical_id,".restored",&actual.object_id,&actual.object_version,actual.stored_bytes,crate::remote_history_logical_identity::IdentityState::Live)?;
 assert_eq!(after.sequence,logical.sequence+2);assert_eq!(after.member.logical_b3,logical.member.logical_b3);
 assert_eq!(fs::read(root.join(&alternate))?,b"synthetic content");
 assert_eq!(fs::read(root.join(&original))?,b"foreign new content");
 assert_eq!(fs::read(root.join("original.bin"))?,b"unrelated root original");
 assert_eq!(fs::read(root.join(".restored"))?,b"unrelated root alternate");
 assert!(matches!(&after.member.stored,crate::remote_history_logical_identity::StoredMember::Ordinary{stored_relative,..} if stored_relative==&alternate));
 assert!(absent(&root.join(".cloudsync-history"))?);
 assert!(adapter.census(&journal)?.records().is_empty());
 fs::write(root.join(".cloudsync-trash").join(op).join("current").join("foreign.bin"),b"unregistered bytes")?;
 assert!(adapter.census(&journal).is_err());
 Ok(())
}

#[cfg(test)]
#[test]
fn alternate_restore_archive_parent_preview_then_owned_nested_create()->Result<()>{
 fixture_owned_history_recycle_lifecycle(0)
}
#[cfg(test)]
#[test]
fn local_owned_recent_reactivation_preserves_both_archive_inodes_at_window_boundary()->Result<()>{
 fixture_owned_history_recycle_lifecycle(1)
}
#[cfg(test)]
#[test]
fn local_owned_recent_expiry_rotates_only_lookup_retains_group_and_tombstone()->Result<()>{
 fixture_owned_history_recycle_lifecycle(2)
}
#[cfg(test)]
#[test]
fn local_owned_recent_unknown_publication_restart_never_rearms_or_reactivates()->Result<()>{
 fixture_owned_history_recycle_lifecycle(3)
}
#[cfg(test)]
fn fixture_owned_history_recycle_lifecycle(case:u8)->Result<()>{
 use cloudsync_base::remote_history::{HistoryInventory,CurrentFileVersion,HistoryMoveObservation,HistoryGroupObservation,HistoryReactivationObservation,QualifiedHistoryReactivation,GroupRestoreChoice,history_status,HistoryFamily,ProviderHistory};
 use cloudsync_base::storage_capability::NativeMoveAvailability;
 use cloudsync_base::remote_recycle::{ScopedOwnedRecycleCapabilities,RecycleOperations,RecycleOpEvidence,NativeRecyclePresence,RecycleAdvertisement,RecycleStrategy,RecycleViewOrigin,recycle_status_for_strategy,RecyclePurgeSelection};
 use crate::remote_history_journal::flow::{archive_then_replace,ReplacementSourcePlan,VerifiedReplacement,observe_history_inventory};
 use crate::remote_history_journal::recycle_flow::{recycle_current_group,restore_group};
 use crate::remote_delete_delay::{RemoteDeleteDelay,PendingDeleteIntent,DelayObservation};
 let d=tempfile::tempdir()?;let root=d.path().join("remote");let state=d.path().join("state");
 fs::create_dir(&root)?;fs::create_dir(&state)?;let root=root.canonicalize()?;let store=Store::Local(root.clone());
 let scope=[81;32];let owner=[82;32];let mut journal=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let root_id=observe_fresh_root(&store)?.context("fixture fresh history")?;
 let nonce="abcdef0123456789abcdef0123456789";
 journal.reserve_root(&root_id,nonce)?;let ticket=journal.arm_root_create(&root_id,nonce)?;
 let history=create_fresh_root(&store,&ticket)?;journal.verify_created_root(ticket,&history)?;
 let transport=LocalHistoryTransport::open(&store,&journal,&history,scope,owner)?;
 let move_cap=QualifiedHistoryMove::measured(HistoryMoveObservation{scope,native_move_without_copy:true,source_version_condition_seen:true,occupied_target_refused:true,stale_source_refused:true,loser_source_preserved:true,exact_source_removed_and_target_readback:true,isolated_cleanup_verified:true})?;
 let hstatus=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,Some(&move_cap),true,Some(3),false);
 fs::write(root.join("original.bin"),b"old version")?;
 let(old,logical)=enroll_fixture_plain_member(&mut journal,&root,scope,owner,"original.bin",b"old version",&root_id)?;
 let current=CurrentFileVersion{logical_id:logical.logical_id,relative:"original.bin".into(),object_id:old.object_id.clone(),object_version:old.object_version.clone(),stored_bytes:old.stored_bytes};
 let source_path=d.path().join("source");fs::write(&source_path,b"new version")?;
 let source=cloudsync_base::upload_source::StableUploadSource::open(&source_path)?;
 let generation=source.generation_fingerprint()?;
 let b3=*blake3::hash(b"new version").as_bytes();
 let source_plan=ReplacementSourcePlan{logical_id:logical.logical_id,relative:"original.bin".into(),native_source_identity:generation.clone(),logical_bytes:11,logical_blake3:b3,source_proof:observation_digest(("fixture-actual-source",&generation,b3))?};
 let replace_op="1234567890abcdef1234567890abcdef";
 let replaced=archive_then_replace(&mut journal,&transport,&move_cap,&hstatus,replace_op,&current,100,&source_plan,
  |plan|{source.verify_unchanged()?;ensure!(source.generation_fingerprint()?==plan.native_source_identity,"fixture source changed");Ok(())},
  |ticket|{
   let path=root.join("fixture-one-stage");let mut stage=security::open_move_locked(&path,true)?;
   let mut input=source.open_reader()?;let content=cloudsync_base::ordinary_file::copy_checked(&mut input,&mut stage,11)?;
   ensure!(content.digest==::hex::encode(b3),"fixture actual content differs");stage.sync_all()?;
   security::rename_locked(&stage,&root.join("original.bin"))?;drop(stage);
   let file=open_observe(&root.join("original.bin"))?;let object=receipt(&file,"original.bin")?;
   Ok(VerifiedReplacement{logical_id:logical.logical_id,logical_bytes:11,logical_blake3:b3,stored_relative:"original.bin".into(),exact_publication_proof:observation_digest(("fixture-actual-publish",ticket.op(),&object,b3))?,object})
  })?;
 let projection=journal.confirmed_history_projection("original.bin")?.context("fixture confirmed history")?;
 journal.settle_history_projected(&projection,observation_digest(("fixture-projected-replacement",&replaced.current.object))?)?;
 let inventory=observe_history_inventory(&journal,&transport)?;
 let owned_cap=ScopedOwnedRecycleCapabilities{scope,operations:RecycleOperations::all(RecycleOpEvidence::Qualified)};
 let recycle_status=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Advertised)},None,Some(owned_cap),RecycleStrategy::MoveToOwnedTrash,Some(true),RecycleViewOrigin::ManagedScopedInventory);
 let(root_id2,absence)=observe_fresh_trash_root(&store)?.context("fixture fresh trash")?;assert_eq!(root_id2,root_id);
 let nonce2="fedcba9876543210fedcba9876543210";
 journal.reserve_trash_root(&root_id,nonce2,absence,&owned_cap)?;let ticket=journal.arm_trash_root_create(&root_id,nonce2,absence)?;
 let(trash,create)=create_fresh_trash_root(&store,&ticket)?;journal.verify_created_trash_root(ticket,&trash,absence,create)?;
 let owned=journal.require_owned_trash_root(&trash)?;let route=journal.bind_owned_trash_route(&trash,&owned_cap,&recycle_status)?;
 let cap=QualifiedHistoryGroup::measured(HistoryGroupObservation{scope,exact_member_id_version:true,no_payload_copy:true,native_recycle_no_clobber:true,native_restore_no_clobber:true,permanent_delete_exact:true,exact_readbacks_and_negative_guards:true})?;
 let recent_cap=QualifiedHistoryReactivation::measured(HistoryReactivationObservation{scope,exact_recycled_member_version:true,native_no_copy:true,target_no_clobber:true,exact_readback:true,negative_guard_verified:true})?;
 let recent=journal.bind_recent_history_authority(&history,&trash,&hstatus,&recycle_status,&owned_cap,&recent_cap)?;
 let authority=journal.bind_group_owned_history(&history)?;
 let adapter=LocalOwnedRecycleAdapter::open(&store,&journal,&owned,Some(&history))?;
 let current=CurrentFileVersion{logical_id:logical.logical_id,relative:"original.bin".into(),object_id:replaced.current.object.object_id.clone(),object_version:replaced.current.object.object_version.clone(),stored_bytes:replaced.current.object.stored_bytes};
 let prior=journal.require_current_ordinary_member(&current)?;
 let intent=PendingDeleteIntent{logical_id:logical.logical_id,relative:"original.bin".into(),expected_remote_id:current.object_id.clone(),expected_remote_version:current.object_version.clone(),baseline_proof:prior.member.committed_membership_proof};
 let mut delay=RemoteDeleteDelay::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
 let local=d.path().join("local");fs::create_dir(&local)?;
 let absent_proof=observation_digest(("fixture-real-local-absent",cloudsync_base::model::ordinary_directory_full_identity(&local)?,"original.bin"))?;
 assert!(!local.join("original.bin").exists());
 assert_eq!(delay.observe_missing(&intent,1000,4,absent_proof)?,DelayObservation::Waiting{due_ms:5000});
 let op="22222222222222222222222222222222";
 let plan=inventory.plan_current_delete_group(current.clone(),GroupDeleteKind::Recycle)?;
 adapter.prepare_group_leaf_parents(&mut journal,&plan,op,&cap)?;
 let remote_proof=observation_digest(("fixture-exact-native-current",transport.observe_original("original.bin")?.context("fixture live absent")?))?;
 let ticket=delay.arm_due(&intent,5000,4,absent_proof,remote_proof)?;
 recycle_current_group(&mut journal,&adapter,&authority,&inventory,&hstatus,&recycle_status,Some(&route),Some(&recent),&cap,ticket,op,current,||Ok(5001),3600)?;
 let projected=delay.confirmed_group_projection("original.bin")?.context("fixture confirmed group")?;
 journal.validate_confirmed_delete_projection(&projected)?;delay.settle_projected_group(&projected,observation_digest(("fixture-projected-delete",op))?)?;
 if case!=0{
  use cloudsync_base::remote_history::RecentDeleteDecision;
  use crate::remote_history_journal::recycle_flow::reactivate_recent_group;
  let h_off=history_status(HistoryFamily::CloudSync,ProviderHistory::Unsupported,NativeMoveAvailability::Advertised,scope,Some(&move_cap),false,Some(3),false);
  assert!(journal.bind_recent_history_authority(&history,&trash,&h_off,&recycle_status,&owned_cap,&recent_cap).is_err());
  let native=recycle_status_for_strategy(false,scope,RecycleAdvertisement{native_presence:NativeRecyclePresence::Present,operations:RecycleOperations::all(RecycleOpEvidence::Advertised)},None,Some(owned_cap),RecycleStrategy::NativeProvider,Some(true),RecycleViewOrigin::NativeScopedInventory);
  assert!(journal.bind_recent_history_authority(&history,&trash,&hstatus,&native,&owned_cap,&recent_cap).is_err());
  // No recent route: no lookup rotation, native/disabled cannot reactivate.
  let count_lookup=||->Result<u64>{ let conn=cloudsync_workspace_state::open(&state)?;Ok(conn.query_row("SELECT count(*) FROM remote_history_recent_lookup",[],|r|r.get(0))?) };
  assert_eq!(count_lookup()?,1);
  assert_eq!(journal.recent_delete_decision(None,"original.bin",3_605_002,3600)?,RecentDeleteDecision::NewLogical);
  assert_eq!(count_lookup()?,1);
  let boundary=5001+3600*1000;
  let old_group=adapter.census(&journal)?;
  assert_eq!(old_group.select_group(op)?.plan.members.len(),2);
  assert!(matches!(journal.recent_delete_decision(Some(&recent),"original.bin",boundary,3600)?,RecentDeleteDecision::Reactivate(v) if v.logical_id==logical.logical_id&&v.group_op==op));
  if case==2{
   assert!(journal.qualify_expired_recycled_new_admission(&recent,"original.bin",&hstatus,&recycle_status,&old_group,boundary,3600).is_err());
   assert_eq!(journal.recent_delete_decision(Some(&recent),"original.bin",boundary+1,3600)?,RecentDeleteDecision::NewLogical);
   assert_eq!(count_lookup()?,0);
   let after=adapter.census(&journal)?;
   assert_eq!(after.records(),old_group.records());
   let conn=cloudsync_workspace_state::open(&state)?;
   let(prior,terminal)=crate::remote_history_logical_identity::unique_recycled_prior(&conn,scope,owner,"original.bin")?.context("fixture expired old identity receipt absent")?;
   assert_eq!(prior.logical_id,logical.logical_id);assert_ne!(terminal,[0;32]);
   assert!(crate::remote_history_logical_identity::require_first_known_path(&conn,scope,owner,"original.bin").is_err());
   assert!(absent(&root.join("original.bin"))?);
   // Exact confirmed expired group admission before any publication.
   let admission=journal.qualify_expired_recycled_new_admission(&recent,"original.bin",&hstatus,&recycle_status,&after,boundary+1,3600)?.context("fixture expired admission absent")?;
   let source_path=d.path().join("expired-source");fs::write(&source_path,b"new logical content")?;
   let src=cloudsync_base::upload_source::StableUploadSource::open(&source_path)?;
   let generation=src.generation_fingerprint()?;let b3=*blake3::hash(b"new logical content").as_bytes();
   let plan=crate::remote_history_journal::new_publication::NewPublicationPlan{relative:"original.bin".into(),stored_relative:"original.bin".into(),native_source_identity:generation.clone(),logical_bytes:19,logical_blake3:b3,
    source_proof:observation_digest(("fixture-expired-source",&generation,b3))?,absence_proof:observation_digest(("fixture-expired-absent",&root_id,&prior.logical_id,terminal,after.purge_preview(&RecyclePurgeSelection::All)?.digest))?};
   let ticket=journal.arm_recycle_only_new_publication("33333333333333333333333333333333",plan,admission)?;
   src.verify_unchanged()?;assert!(absent(&root.join("original.bin"))?);
   let path=root.join("fixture-expired-final-stage");let mut stage=security::open_move_locked(&path,true)?;
   let mut input=src.open_reader()?;let content=cloudsync_base::ordinary_file::copy_checked(&mut input,&mut stage,19)?;
   ensure!(content.digest==::hex::encode(b3),"fixture expired final content differs");stage.sync_all()?;
   security::rename_locked(&stage,&root.join("original.bin"))?;drop(stage);
   let file=open_observe(&root.join("original.bin"))?;let object=receipt(&file,"original.bin")?;
   let proof=observation_digest(("fixture-expired-actual-publication",&object,b3))?;
   let projection=journal.confirm_first_new_publication(ticket,object,proof)?;
   assert_ne!(projection.current().logical_id,logical.logical_id);
   assert_eq!(projection.current().member.logical_b3,b3);
   journal.settle_new_publication_projected(&projection,observation_digest(("fixture-expired-projection",proof))?)?;
   assert_eq!(adapter.census(&journal)?.records(),old_group.records());
   assert_eq!(count_lookup()?,0);
   assert_eq!(fs::read(root.join("original.bin"))?,b"new logical content");
   return Ok(());
  }
  // Actual common native movement and one final publication inode. No
  // archived member is copied; read back both exact original native IDs.
  let reappeared=d.path().join("recent-source");fs::write(&reappeared,b"recent content")?;
  let src=cloudsync_base::upload_source::StableUploadSource::open(&reappeared)?;
  let generation=src.generation_fingerprint()?;let b3=*blake3::hash(b"recent content").as_bytes();
  let source=ReplacementSourcePlan{logical_id:logical.logical_id,relative:"original.bin".into(),native_source_identity:generation.clone(),logical_bytes:14,logical_blake3:b3,source_proof:observation_digest(("fixture-recent-actual-source",&generation,b3))?};
  let attempted=reactivate_recent_group(&mut journal,&adapter,&transport,&recent,&recent_cap,&source,boundary,3600,boundary,
   |plan|{src.verify_unchanged()?;ensure!(src.generation_fingerprint()?==plan.native_source_identity,"fixture recent source changed");Ok(())},
   |ticket|{
    if case==3{anyhow::bail!("fixture publication outcome lost after durable arm")}
    let path=root.join("fixture-recent-final-stage");let mut stage=security::open_move_locked(&path,true)?;
    let mut input=src.open_reader()?;let content=cloudsync_base::ordinary_file::copy_checked(&mut input,&mut stage,14)?;
    ensure!(content.digest==::hex::encode(b3),"fixture recent bytes differ");stage.sync_all()?;
    security::rename_locked(&stage,&root.join("original.bin"))?;drop(stage);
    let file=open_observe(&root.join("original.bin"))?;let object=receipt(&file,"original.bin")?;
    Ok(VerifiedReplacement{logical_id:logical.logical_id,logical_bytes:14,logical_blake3:b3,stored_relative:"original.bin".into(),exact_publication_proof:observation_digest(("fixture-recent-publish",ticket.plan().group_op.as_str(),&object,b3))?,object})
   });
  if case==3{
   assert!(attempted.is_err());
   assert!(absent(&root.join("original.bin"))?);
   let older=cloudsync_base::remote_history::archive_path("original.bin",100)?;
   let former=cloudsync_base::remote_history::archive_path("original.bin",boundary)?;
   assert_eq!(direct_local_file_id(&open_observe(&root.join(&older))?)?,old.object_id);
   assert_eq!(direct_local_file_id(&open_observe(&root.join(&former))?)?,replaced.current.object.object_id);
   drop(journal);
   let mut restarted=HistoryJournal::open(cloudsync_workspace_state::open(&state)?,scope,owner)?;
   assert_eq!(restarted.recent_delete_decision(Some(&recent),"original.bin",boundary,3600)?,RecentDeleteDecision::Hold);
   let attempted_again=reactivate_recent_group(&mut restarted,&adapter,&transport,&recent,&recent_cap,&source,boundary,3600,boundary,
    |_|Ok(()),|_|panic!("armed unknown publication must never redispatch"));
   assert!(attempted_again.is_err());
   assert!(absent(&root.join("original.bin"))?);
   assert_eq!(direct_local_file_id(&open_observe(&root.join(&older))?)?,old.object_id);
   assert_eq!(direct_local_file_id(&open_observe(&root.join(&former))?)?,replaced.current.object.object_id);
   return Ok(());
  }
  let result=attempted?.context("fixture actual reactivation missing")?;
  assert_eq!(result.current.logical_id,logical.logical_id);assert!(!result.needs_source_rescan);
  let projected=journal.confirmed_reactivation_projection("original.bin")?.context("fixture reactivation projection absent")?;
  assert_eq!(projected.current().logical_id,logical.logical_id);
  journal.settle_reactivation_projected(&projected,observation_digest(("fixture-projected-reactivation",&result.current.object))?)?;
  assert!(adapter.census(&journal)?.records().is_empty());
  let older=cloudsync_base::remote_history::archive_path("original.bin",100)?;
  let former=cloudsync_base::remote_history::archive_path("original.bin",boundary)?;
  assert_eq!(fs::read(root.join(&older))?,b"old version");
  assert_eq!(fs::read(root.join(&former))?,b"new version");
  assert_eq!(direct_local_file_id(&open_observe(&root.join(&older))?)?,old.object_id);
  assert_eq!(direct_local_file_id(&open_observe(&root.join(&former))?)?,replaced.current.object.object_id);
  assert_eq!(fs::read(root.join("original.bin"))?,b"recent content");
  assert_eq!(count_lookup()?,0);
  return Ok(());
 }
 fs::create_dir_all(root.join("New/Sub"))?; // ordinary live parent, NOT history parent
 let target=plan.restore_plan(GroupRestoreChoice::Alternate{relative:"New/Sub/restored.bin".into(),explicit_user_choice:true})?;
 let inventory=adapter.census(&journal)?;let record=inventory.select_group(op)?.clone();
 let prepared=adapter.restore_preparation(&journal,&record,&target)?;
 let parents=prepared.parents.as_ref().context("fixture missing alternate archive parents")?;
 assert_eq!(parents.missing,vec!["New".to_owned(),"New/Sub".to_owned()]);
 assert_eq!(parents.first_parent_id,history.history_folder_id);
 assert!(!root.join(HISTORY_ROOT).join("New").exists(),"preview created remote directory");
 let inv_digest=inventory.purge_preview(&RecyclePurgeSelection::All)?.digest;
 // An unowned directory appearing after preview is never adopted or moved into.
 fs::create_dir(root.join(HISTORY_ROOT).join("New"))?;
 assert!(restore_group(&mut journal,&adapter,&cap,op,&inv_digest,prepared.preview,target.choice.clone(),||Ok(5002),3600).is_err());
 assert!(adapter.census(&journal)?.records().len()==1);
 fs::remove_dir(root.join(HISTORY_ROOT).join("New"))?;
 let fresh=adapter.restore_preparation(&journal,&record,&target)?;assert_eq!(fresh.preview,prepared.preview);
 let restored=restore_group(&mut journal,&adapter,&cap,op,&inv_digest,fresh.preview,target.choice.clone(),||Ok(5003),3600)?;
 assert_eq!(restored.member_count,2);assert!(adapter.census(&journal)?.records().is_empty());
 let archive=cloudsync_base::remote_history::archive_path("New/Sub/restored.bin",100)?;
 assert_eq!(fs::read(root.join(&archive))?,b"old version");
 assert_eq!(fs::read(root.join("New/Sub/restored.bin"))?,b"new version");
 let old_file=open_observe(&root.join(&archive))?;assert_eq!(direct_local_file_id(&old_file)?,old.object_id);
 let current_file=open_observe(&root.join("New/Sub/restored.bin"))?;assert_eq!(direct_local_file_id(&current_file)?,replaced.current.object.object_id);
 let created=transport.verify_directory(&journal,"New/Sub")?;
 assert_eq!(created,cloudsync_base::model::ordinary_directory_full_identity(&root.join(HISTORY_ROOT).join("New/Sub"))?);
 Ok(())
}

impl LocalOwnedRecycleAdapter{
 pub fn restore_preparation_readonly(&self,journal:&crate::remote_history_journal::HistoryReadView<'_>,record:&RecycledGroupRecord,plan:&HistoryGroupRestorePlan)->Result<crate::remote_recycle_transport::RestorePreparation>{
  ensure!(self.current.is_none()&&self.destination.is_none(),"single bound current or recent destination restore not qualified");
  ensure!(record.origin==RecycledGroupOrigin::Managed&&record.plan.restore_plan(plan.choice.clone())?==*plan,"restore plan differs");
  ensure!(record.plan.scope==self.scope()&&record.plan.owner==self.owner(),"restore group owner changed");
  let prior=journal.restore_prior_member(record)?;
  use crate::remote_history_logical_identity::StoredMember;
  let StoredMember::Ordinary{stored_relative,..}=&prior.member.stored else{bail!("packed restore requires catalog")};
  let current=plan.target_relatives.last().context("restore current target absent")?;
  let encoded=if stored_relative==&prior.member.logical_relative{None}else{
   ensure!(cloudsync_base::extension_rules::ordinary_files_namespace_path(&prior.member.logical_relative)?==*stored_relative,"stored prior layout unknown");
   Some(cloudsync_base::extension_rules::ordinary_files_namespace_path(current)?)
  };
  let parents=self.plan_archive_parents_readonly(journal,record,plan)?;
  let observed=self.observe_target_pairs_readonly(journal,record,&plan.target_relatives,encoded.as_deref(),parents.as_ref())?;
  let current_parent=observed.last().and_then(|(_,_,_,p)|p.clone()).context("actual live restore parent absent")?;
  let layout=if let Some(stored)=encoded{
   let(_,path,_,parent_id)=observed.last().context("encoded restore physical current proof absent")?;
   ensure!(path==&stored,"encoded restore target proof differs");
   Some(crate::remote_recycle_transport::RestoreStoredLayout{scope:self.scope(),owner:self.owner(),root_id:self.root_id().into(),group_op:record.group_op.clone(),logical:current.clone(),stored,parent_id:parent_id.clone().context("encoded restore parent native ID absent")?,content_b3:prior.member.logical_b3})
  }else{None};
  // Deterministic metadata proof, includes logical and actual physical target
  // and exact native parent. Preview and apply observe it once each.
  let preview=observation_digest(("owned-restore-targets-v3",self.scope(),self.owner(),&self.trash.proof,&record.group_op,plan,observed,&layout,&parents))?;
  Ok(crate::remote_recycle_transport::RestorePreparation{preview,layout,parents,current_parent:Some(current_parent)})
 }
}
